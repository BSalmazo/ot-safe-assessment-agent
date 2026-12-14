"""Approved package management for the workbench and its private environment."""
from contextlib import contextmanager
from dataclasses import dataclass
from fcntl import LOCK_EX, flock
from hashlib import file_digest
from importlib.metadata import PackageNotFoundError, version
import json
import os
from pathlib import Path
import platform
import re
from selectors import DefaultSelector, EVENT_READ
import shutil
import signal
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import monotonic
from uuid import uuid4

from .persistence import atomic_write_json
from .updates import Installation


class DependencyError(ValueError):
    pass


class AdministratorAuthenticationRequired(DependencyError):
    pass


@dataclass(frozen=True)
class Package:
    level: str
    manager: str
    version: str = ""

    def requirement(self, name):
        return f"{name}=={self.version}" if self.version else name


PACKAGES = {
    "PyYAML": Package("required", "python", "6.0.3"),
    "textual": Package("recommended", "python", "1.0.0"),
    "tcpdump": Package("recommended", "apt"),
    "tshark": Package("recommended", "apt"),
    "nmap": Package("optional", "apt"),
    "docker": Package("optional", "apt"),
    "pymodbus": Package("optional", "python", "3.16.3"),
    "python-snap7": Package("optional", "python", "3.8.0"),
    "asyncua": Package("optional", "python", "2.2.0"),
    "openai": Package("optional", "python", "1.93.0"),
}
APT_NAMES = {"docker": "docker.io"}
ARCHITECTURES = {"aarch64", "x86_64"}
WHEEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{1,250}\.whl")
DIGEST = re.compile(r"[a-f0-9]{64}")
GENERATION = re.compile(r"[a-f0-9]{32}")
UNPRINTABLE = re.compile(r"[^\x20-\x7e]")
DEBIAN_SOURCES = (
    "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian trixie main\n"
    "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian trixie-updates main\n"
    "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian-security trixie-security main\n"
)


def supported_debian():
    try:
        info = platform.freedesktop_os_release()
    except OSError:
        return False
    return info.get("ID") == "debian" and info.get("VERSION_ID") == "13" and platform.machine() in ARCHITECTURES


def _python_version(name):
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def _apt_version(name):
    if not Path("/usr/bin/dpkg-query").is_file():
        return None
    proc = subprocess.run(
        ["/usr/bin/dpkg-query", "--show", "--showformat=${db:Status-Status} ${Version}", APT_NAMES.get(name, name)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5,
    )
    status, _, version = proc.stdout.partition(" ")
    return version.strip() if status == "installed" else None


@contextmanager
def _apt_sources():
    with TemporaryDirectory(prefix="otsafe-debian-") as directory:
        sources = Path(directory) / "otsafe.list"
        sources.write_text(DEBIAN_SOURCES, encoding="utf-8")
        yield ["-o", f"Dir::Etc::sourcelist={sources}", "-o", "Dir::Etc::sourceparts=-",
               "-o", "APT::Get::List-Cleanup=0"]


def _candidate(name, apt_options):
    proc = subprocess.run(
        ["/usr/bin/apt-cache", *apt_options, "policy", APT_NAMES.get(name, name)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
    )
    return next((line.split(":", 1)[1].strip() for line in proc.stdout.splitlines()
                 if line.startswith("  Candidate:") and "(none)" not in line), None)


def inspect(*, updates=False):
    """Check installed packages and optionally compare approved versions and local APT indexes."""
    def rows(apt_options=None):
        for name, package in PACKAGES.items():
            current = _python_version(name) if package.manager == "python" else _apt_version(name)
            candidate = package.version or (_candidate(name, apt_options) if apt_options else None)
            state = "missing" if current is None else "installed"
            if current is not None and package.version and current != package.version:
                state = "different_version"
            yield {"name": name, "level": package.level, "manager": package.manager, "installed": current,
                   "approved_or_candidate": candidate if updates else None, "status": state,
                   "update_review": ("different" if current != candidate else "current") if updates and candidate else None}

    if updates and supported_debian() and Path("/usr/bin/apt-cache").is_file():
        with _apt_sources() as options:
            return tuple(rows(options))
    return tuple(rows())


def describe(rows):
    suffix = "System actions are available on Debian 13." if supported_debian() else (
        "System package actions require Debian 13. Python package actions require a managed installation.")
    result = ["Name · tier · installed version · approved/candidate version"]
    result.extend(f"{row['name']} · {row['level']} · {row['installed'] or 'missing'}"
                  + (f" · {row['approved_or_candidate']}" if row["approved_or_candidate"] else "") for row in rows)
    return "\n".join((*result, "", suffix))


def select(action, requested=(), *, allow_system=False):
    invalid = set(requested).difference(PACKAGES)
    if invalid:
        raise DependencyError("Choose only packages listed by otsafe dependencies check.")
    if requested:
        selected = tuple(dict.fromkeys(requested))
    elif action == "recommended":
        selected = tuple(name for name, item in PACKAGES.items() if item.level in {"required", "recommended"}
                         and (allow_system or item.manager == "python"))
    elif action == "all":
        selected = tuple(name for name, item in PACKAGES.items() if allow_system or item.manager == "python")
    elif action == "repair":
        selected = tuple(row["name"] for row in inspect() if row["level"] != "optional"
                         and row["status"] != "installed" and (allow_system or row["manager"] == "python"))
    else:
        raise DependencyError("Select one or more packages.")
    if not allow_system and any(PACKAGES[name].manager == "apt" for name in selected):
        raise DependencyError("System packages require separate approval with --system.")
    return selected


def _environment():
    env = {key: value for key, value in os.environ.items() if key in {
        "HOME", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "http_proxy", "https_proxy", "no_proxy",
        "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    }}
    return env | {"LC_ALL": "C.UTF-8", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "PIP_CONFIG_FILE": os.devnull,
                  "DEBIAN_FRONTEND": "noninteractive"}


def _run(arguments, emit, *, retain_terminal=False):
    """Stream bounded plain-text output, with no inherited stdin or shell."""
    with subprocess.Popen([str(arg) for arg in arguments], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd="/", env=_environment(),
                          start_new_session=not retain_terminal) as child, DefaultSelector() as selector:
        selector.register(child.stdout, EVENT_READ)
        deadline = monotonic() + 600
        pending = ""
        try:
            while selector.get_map():
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise DependencyError("Package operation timed out. Review the log and retry Repair.")
                for key, _ in selector.select(min(remaining, 0.25)):
                    chunk = os.read(key.fd, 8192)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        break
                    lines = (pending + chunk.decode("utf-8", errors="replace")).split("\n")
                    pending = lines.pop()
                    for line in lines:
                        emit(UNPRINTABLE.sub("", line)[:600])
                    pending = pending[-2048:]
            if pending:
                emit(UNPRINTABLE.sub("", pending)[:600])
            if child.wait(timeout=max(0.1, deadline - monotonic())):
                raise DependencyError("Package operation failed. Review the installation log.")
        finally:
            if child.poll() is None:
                child.terminate() if retain_terminal else os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill() if retain_terminal else os.killpg(child.pid, signal.SIGKILL)


def _cache(data):
    return data / "dependency-cache" / f"{platform.machine()}-cp{sys.version_info.major}{sys.version_info.minor}"


def _selection(cache):
    pointer = cache / "current.json"
    if not pointer.is_file():
        return None
    try:
        data = json.loads(pointer.read_text(encoding="utf-8"))
        names = data["packages"]
        generation = data["generation"]
        wheels = data["wheels"]
        if (not GENERATION.fullmatch(generation) or not names or len(names) != len(set(names))
                or any(name not in PACKAGES or PACKAGES[name].manager != "python" for name in names)
                or not wheels or len(wheels) > 160
                or any(not WHEEL.fullmatch(name) or not DIGEST.fullmatch(sha) for name, sha in wheels.items())):
            raise ValueError
        return generation, names, wheels
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        raise DependencyError("The reviewed dependency cache is unreadable. Review its location before repairing.") from error


def _hash(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def _pip(python):
    return [python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check", "--no-input"]


def _requirements(names):
    return [PACKAGES[name].requirement(name) for name in names]


def _install_wheels(python, wheelhouse, names, emit, *, repair=False):
    _run([*_pip(python), "install", "--no-index", "--only-binary=:all:", "--find-links", wheelhouse,
          *(["--force-reinstall"] if repair else []), *_requirements(names)], emit)
    _run([*_pip(python), "check"], emit)


@contextmanager
def _cache_lock(cache):
    cache.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(cache / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        flock(stream, LOCK_EX)
        yield


def restore_cached(data, python, emit=print):
    """Replay the approved wheels offline before switching an installation."""
    cache = _cache(data)
    if not cache.is_dir():
        return
    with _cache_lock(cache):
        selected = _selection(cache)
        if selected is None:
            return
        generation, names, hashes = selected
        wheelhouse = cache / generation
        real = {wheel.name: _hash(wheel) for wheel in wheelhouse.iterdir() if wheel.is_file() and not wheel.is_symlink()}
        if real != hashes:
            raise DependencyError("Reviewed dependency wheel hashes did not match. The existing installation is unchanged.")
        emit("Restoring selected Python dependencies from the verified offline cache.")
        _install_wheels(python, wheelhouse, names, emit)


def _install_python(data, python, names, emit, *, repair=False):
    cache = _cache(data)
    with _cache_lock(cache):
        previous = _selection(cache)
        all_names = sorted(set(names).union(previous[1] if previous else ()))
        generation = uuid4().hex
        with TemporaryDirectory(dir=cache) as staging:
            wheelhouse = Path(staging)
            emit("Downloading reviewed Python packages from PyPI into the private wheel cache.")
            _run([*_pip(python), "download", "--index-url", "https://pypi.org/simple",
                  "--only-binary=:all:", "--dest", wheelhouse, *_requirements(all_names)], emit)
            hashes = {wheel.name: _hash(wheel) for wheel in wheelhouse.iterdir()}
            if not hashes or len(hashes) > 160 or any(not WHEEL.fullmatch(name) for name in hashes):
                raise DependencyError("PyPI returned an unexpected wheel set.")
            _install_wheels(python, wheelhouse, all_names, emit, repair=repair)
            wheelhouse.rename(cache / generation)
            atomic_write_json(cache / "current.json", {"generation": generation, "packages": all_names, "wheels": hashes})
        if previous is not None:
            shutil.rmtree(cache / previous[0], ignore_errors=True)


def selection_summary(names):
    python = [name for name in names if PACKAGES[name].manager == "python"]
    system = [name for name in names if PACKAGES[name].manager == "apt"]
    steps = []
    if python:
        steps.append("PyPI → private OT Safe environment: " + ", ".join(_requirements(python)))
    if system:
        steps.append("Official Debian repositories → system APT (administrator): " + ", ".join(system))
    return "\n".join(steps)


@contextmanager
def package_log(echo):
    directory = Installation.current().versions.parent / "dependency-cache"
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    log = directory / "last.log"
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            def emit(line):
                if stream.tell() < 256 * 1024:
                    stream.write(line + "\n")
                echo(line)

            yield emit
        finally:
            stream.close()
            temporary.replace(log)
            echo(f"Installation log: {log}")


def _authenticate_admin(*, terminal_admin):
    sudo = ["/usr/bin/sudo"]
    if terminal_admin:
        if not (sys.stdin.isatty() and sys.stderr.isatty()):
            raise AdministratorAuthenticationRequired("Run this command in an interactive terminal.")
        # sudo owns the terminal prompt. Its input and output bypass the package log.
        validation = subprocess.run([*sudo, "-v"], timeout=180, env=_environment(), cwd="/")
    else:
        validation = subprocess.run([*sudo, "-n", "-v"], timeout=10, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    env=_environment(), cwd="/", start_new_session=True)
    if validation.returncode:
        raise AdministratorAuthenticationRequired("Administrator authentication is required.")


def terminal_install_command(names, *, repair=False):
    selected = select("selected", names, allow_system=True)
    action = "repair" if repair else "install"
    return f"otsafe dependencies {action} --system --terminal-admin " + " ".join(selected)


def install(names, *, approved=False, system=False, repair=False, terminal_admin=False, emit=print):
    """Apply one reviewed selection. Merely checking or planning never installs."""
    if approved is not True:
        raise DependencyError("Explicit approval is required before downloading or installing packages.")
    names = select("selected", names, allow_system=system)
    python_names = tuple(name for name in names if PACKAGES[name].manager == "python")
    apt_names = tuple(APT_NAMES.get(name, name) for name in names if PACKAGES[name].manager == "apt")
    sudo = [] if os.geteuid() == 0 else ["/usr/bin/sudo", "-n"]
    if apt_names:
        if not supported_debian():
            raise DependencyError("System package management requires Debian 13 on AArch64 or x86_64.")
        if sudo and not Path(sudo[0]).is_file():
            raise DependencyError("System packages require sudo or a Debian administrator.")
        if sudo:
            _authenticate_admin(terminal_admin=terminal_admin)
    if python_names:
        installation = Installation.current()
        with installation.lock():
            entry = installation.active()
            python = entry.with_name("python")
            if Path(sys.prefix).resolve() != entry.parent.parent:
                raise DependencyError("Launch the active managed otsafe executable before installing Python dependencies.")
            _install_python(installation.versions.parent, python, python_names, emit, repair=repair)
    if apt_names:
        with _apt_sources() as options:
            base = [*sudo, "/usr/bin/apt-get", *options]
            emit("Refreshing official Debian package indexes.")
            _run([*base, "update"], emit, retain_terminal=terminal_admin)
            emit("Installing selected Debian system packages.")
            _run([*base, "-y", "--no-install-recommends", "-o", "Dpkg::Use-Pty=0",
                  "-o", "Dpkg::Options::=--force-confold",
                  *(["--reinstall"] if repair else []), "install", *apt_names], emit, retain_terminal=terminal_admin)
    emit("Dependency operation completed. Capability checks can be refreshed.")


if __name__ == "__main__":
    # Installer-only entry point. Replay is local and uses a previously approved cache.
    restore_cached(Path(sys.argv[1]), Path(sys.executable))
