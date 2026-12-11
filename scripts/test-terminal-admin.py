"""Verify the OS sudo prompt using a disposable non-root Debian CI account."""
from errno import EIO
import os
from pathlib import Path
import pty
from pwd import getpwnam
from secrets import token_hex
from select import select
import shutil
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic


def approve_in_terminal(account, entry, environment, password):
    pid, terminal = pty.fork()
    if pid == 0:
        os.chown(os.ttyname(0), account.pw_uid, account.pw_gid)
        os.initgroups(account.pw_name, account.pw_gid)
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
        os.chdir(account.pw_dir)
        os.execve(entry, [entry, "dependencies", "repair", "--system", "--terminal-admin", "--yes", "nmap"],
                  environment)
    output = bytearray()
    sent = False
    done = False
    try:
        deadline = monotonic() + 180
        while monotonic() < deadline:
            if select([terminal], [], [], 0.1)[0]:
                try:
                    block = os.read(terminal, 8192)
                except OSError as error:
                    if error.errno != EIO:
                        raise
                    break
                if not block:
                    break
                output.extend(block)
                if not sent and b"password for " in output:
                    os.write(terminal, password.encode() + b"\n")
                    sent = True
        else:
            raise TimeoutError("The Debian terminal authentication test exceeded its deadline.")
        _, status = os.waitpid(pid, 0)
        done = True
        if status != 0:
            status_output = bytes(output).replace(password.encode(), b"[fixture credential]").decode(errors="replace")
            raise RuntimeError(status_output[-4000:])
        assert sent and password.encode() not in output
    finally:
        if not done:
            try:
                os.kill(pid, signal.SIGHUP)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
        os.close(terminal)


def main(source):
    account_name = "otsafe-ci-" + token_hex(4)
    password = token_hex(16)
    with TemporaryDirectory(prefix="otsafe-terminal-ci-") as directory:
        root = Path(directory)
        home = root / "operator"
        home.mkdir()
        bundle = home / "bundle"
        shutil.copytree(source, bundle)
        subprocess.run(["useradd", "-M", "-d", str(home), "-s", "/bin/sh", "-G", "sudo", account_name], check=True)
        try:
            account = getpwnam(account_name)
            subprocess.run(["chpasswd"], input=f"{account_name}:{password}\n", text=True, check=True)
            root.chmod(0o711)
            for path in (home, *home.rglob("*")):
                os.chown(path, account.pw_uid, account.pw_gid)
            environment = {
                "HOME": str(home), "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
                "OTSAFE_DATA_DIR": str(home / "data"), "OTSAFE_BIN_DIR": str(home / "bin"),
            }
            user = ["runuser", "-u", account_name, "--"]
            subprocess.run([*user, "/bin/bash", bundle / "install.sh", "--offline"], env=environment,
                           stdout=subprocess.DEVNULL, check=True)
            entry = str(home / "bin/otsafe")
            background = subprocess.run(
                [*user, entry, "dependencies", "repair", "--system", "--yes", "nmap"],
                env=environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
            )
            assert background.returncode == 1 and b"--terminal-admin" in background.stderr
            approve_in_terminal(account, entry, environment, password)
            logs = (home / "data/dependency-cache/last.log").read_bytes()
            assert b"Dependency operation completed" in logs and password.encode() not in logs
            print("A non-root operator used the OS sudo password prompt. The package log contained no password.")
        finally:
            subprocess.run(["userdel", account_name], check=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]).absolute())
