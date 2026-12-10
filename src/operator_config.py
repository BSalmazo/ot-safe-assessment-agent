"""Validated, local operator configuration shared by the CLI and TUI."""
from dataclasses import asdict, dataclass, field
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re

from .authorization import scope_from_policy, valid_ports
from .contracts import Profile
from .local_evidence import read_regular_file
from .monitor_acquisition import valid_interface
from .persistence import atomic_write_json
from .target_models import FollowUp, Mode, TargetRequest

IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")


class ConfigError(ValueError):
    """Errors contain only a fixed message, never raw config contents."""


@dataclass(frozen=True)
class Preferences:
    mode: str = "full"
    output_format: str = "plain"
    reports_dir: str = "reports"
    ai_model: str | None = None


@dataclass(frozen=True)
class RegisteredTarget:
    ip: str
    ports: tuple[int, ...]
    fixture: str | None = None
    authorized_live: bool = False
    timeout_ms: int = 3000
    allow_public: bool = False

    def request(self, name: str, root: Path, mode: Mode,
                checks: tuple[FollowUp, ...] = ()) -> TargetRequest:
        profile = Profile.NETWORK_DISCOVERY if self.authorized_live else Profile.OT_ASSESSMENT
        address = ip_address(self.ip)
        policy = {
            "mode": profile.value,
            "passive_only": not self.authorized_live,
            "allowed_actions": ["tcp_connect" if self.authorized_live else "passive_inventory_parse"],
            "network": {"timeout_ms": self.timeout_ms, "allow_public_tcp": self.allow_public},
            "scope": {
                "allowed_subnets": [f"{address}/{address.max_prefixlen}"],
                "allowed_assets": [name],
                "tcp_targets": [
                    {"asset_id": name, "ip": self.ip, "ports": list(self.ports)}
                ] if self.authorized_live else [],
            },
        }
        return TargetRequest(
            self.ip, name, None, self.ports, profile, mode,
            fixture=(root / self.fixture).resolve() if self.fixture is not None else None,
            live=self.authorized_live, approved=self.authorized_live,
            checks=checks, inline_policy=policy,
        )


@dataclass(frozen=True)
class AcquisitionSource:
    interface: str | None = None
    diagnostic: str | None = None


def validate_source(value, source):
    try:
        target = ip_address(value)
    except ValueError as error:
        raise ConfigError("Acquisition sources require a literal IP.") from error
    if (str(target) != value or "%" in value or target.is_multicast or target.is_unspecified
            or (source.interface is None and source.diagnostic is None)
            or (source.interface is not None and
                (not valid_interface(source.interface) or target.is_loopback != (source.interface == "lo")))
            or (source.diagnostic is not None and
                (not _path_field(source.diagnostic) or not Path(source.diagnostic).is_absolute()))):
        raise ConfigError("Invalid acquisition source. Use an exact IP, dedicated interface, or absolute diagnostic path.")
    return source


@dataclass(frozen=True)
class OperatorConfig:
    path: Path
    preferences: Preferences = field(default_factory=Preferences)
    targets: dict[str, RegisteredTarget] = field(default_factory=dict)
    sources: dict[str, AcquisitionSource] = field(default_factory=dict)

    @property
    def sessions_path(self) -> Path:
        return self.path.parent / "sessions.sqlite3"

    @property
    def reports_dir(self) -> Path:
        return (self.path.parent / self.preferences.reports_dir).resolve()

    @property
    def sources_path(self) -> Path:
        return self.path.with_name(self.path.name + ".sources.json")

    def request(self, selection: str, mode: Mode | None = None,
                checks: tuple[FollowUp, ...] = ()) -> TargetRequest:
        name = selection
        if name not in self.targets:
            matches = [key for key, entry in self.targets.items() if entry.ip == selection]
            if len(matches) != 1:
                reason = "IP matches multiple registered targets; use a name." if matches else (
                    "Target is not authorized in this configuration. Register it with otsafe config add."
                )
                raise ConfigError(reason)
            name = matches[0]
        return self.targets[name].request(name, self.path.parent, mode or Mode(self.preferences.mode), checks)

    def store(self) -> None:
        try:
            atomic_write_json(self.path, {
                "schema_version": 1,
                "preferences": asdict(self.preferences),
                "targets": {name: asdict(target) for name, target in self.targets.items()},
            })
        except OSError as error:
            raise ConfigError("Could not save configuration.") from error

    def store_sources(self) -> None:
        try:
            atomic_write_json(self.sources_path, {ip: asdict(source) for ip, source in self.sources.items()})
        except OSError as error:
            raise ConfigError("Could not save acquisition source bindings.") from error


def default_config_path() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "otsafe" / "config.json"


def _path_field(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and all(ord(char) >= 32 and ord(char) != 127 for char in value)


def validate_preferences(prefs: Preferences) -> Preferences:
    if (
        prefs.mode not in {"quick", "full", "interactive"}
        or prefs.output_format not in {"plain", "json"}
        or not _path_field(prefs.reports_dir)
        or (prefs.ai_model is not None and (not isinstance(prefs.ai_model, str) or not MODEL.fullmatch(prefs.ai_model)))
    ):
        raise ConfigError("Invalid preferences. Check mode, format, report directory and AI model name.")
    return prefs


def validate_target(name: str, target: RegisteredTarget) -> RegisteredTarget:
    if (
        not isinstance(name, str) or not IDENTIFIER.fullmatch(name)
        or not isinstance(target.ip, str) or "%" in target.ip
        or not valid_ports(target.ports)
        or type(target.authorized_live) is not bool
        or target.authorized_live == (target.fixture is not None)
        or (target.fixture is not None and not _path_field(target.fixture))
        or type(target.allow_public) is not bool
        or (target.allow_public and not target.authorized_live)
        or type(target.timeout_ms) is not int or not 1 <= target.timeout_ms <= 30_000
    ):
        raise ConfigError("Invalid target. Check literal IP, ports, budget and exactly one evidence source.")
    try:
        normalized = RegisteredTarget(str(ip_address(target.ip)), tuple(target.ports),
                                      target.fixture, target.authorized_live, target.timeout_ms, target.allow_public)
        request = normalized.request(name, Path.cwd(), Mode.QUICK)
        scope_from_policy(request.inline_policy)
    except ValueError as error:
        raise ConfigError("Invalid IP or unauthorized live endpoint. Use a registered lab address; public TCP requires explicit opt-in.") from error
    return normalized


def load_config(path: Path, *, allow_missing: bool = False) -> OperatorConfig:
    path = path.expanduser().absolute()
    empty = OperatorConfig(path)
    try:
        source_data = json.loads(read_regular_file(empty.sources_path, 262_144))
        sources = {ip: validate_source(ip, AcquisitionSource(**entry)) for ip, entry in source_data.items()}
    except FileNotFoundError:
        sources = {}
    except (OSError, ValueError, TypeError, AttributeError, RecursionError) as error:
        raise ConfigError("Invalid acquisition source bindings.") from error
    try:
        with path.open("rb") as stream:
            raw = stream.read(262_145)
        if len(raw) > 262_144:
            raise ValueError("config too large")
        data = json.loads(raw)
    except FileNotFoundError as error:
        if allow_missing or sources:
            return OperatorConfig(path, sources=sources)
        raise ConfigError("Configuration missing. Run otsafe config init, then otsafe config add.") from error
    except (OSError, ValueError, RecursionError) as error:
        raise ConfigError("Could not read configuration JSON.") from error
    try:
        if type(data["schema_version"]) is not int or data["schema_version"] != 1 or set(data) - {
            "schema_version", "targets", "preferences",
        }:
            raise ValueError("invalid schema")
        prefs = Preferences(**data.get("preferences", {}))
        targets = {name: validate_target(name, RegisteredTarget(**value))
                   for name, value in data["targets"].items()}
        return OperatorConfig(path, validate_preferences(prefs), targets, sources)
    except ConfigError:
        raise
    except (TypeError, KeyError, AttributeError, ValueError) as error:
        raise ConfigError("Invalid configuration schema or unknown field.") from error
