"""Settings from environment variables. Anything unsafe stops startup."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

API_PREFIX = "/nms/api/v2.1"
MIN_TOKEN_LENGTH = 32


class ConfigError(Exception):
    """A setting is missing or unsafe."""


@dataclass(frozen=True)
class Config:
    api_base: str
    uisp_token: str = field(repr=False)
    connector_token: str = field(repr=False, default="")
    ca_file: str | None = None
    enable_writes: bool = False
    host: str = "127.0.0.1"
    port: int = 8080
    allowed_hosts: tuple[str, ...] = ()


def _secret(env: Mapping[str, str], name: str) -> str:
    """Read NAME, or the file named by NAME_FILE (Docker/systemd secrets)."""
    path = env.get(f"{name}_FILE", "").strip()
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ConfigError(f"Cannot read {name}_FILE: {exc.strerror}") from None
    return env.get(name, "").strip()


def _api_base(raw: str) -> str:
    parts = urlsplit(raw.strip())
    if parts.scheme != "https" or not parts.hostname:
        raise ConfigError("UISP_URL must be an https:// address, e.g. https://uisp.example.com")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ConfigError("UISP_URL must not contain a login, query or fragment")
    if parts.path.strip("/"):
        raise ConfigError("UISP_URL must be the bare address, with no path after it")
    return f"https://{parts.netloc}{API_PREFIX}"


def load_config(env: Mapping[str, str] | None = None, *, http: bool = True) -> Config:
    env = os.environ if env is None else env
    uisp_token = _secret(env, "UISP_TOKEN")
    if not uisp_token:
        raise ConfigError("UISP_TOKEN (or UISP_TOKEN_FILE) is required")

    connector_token = _secret(env, "CONNECTOR_TOKEN")
    if http and len(connector_token) < MIN_TOKEN_LENGTH:
        raise ConfigError(
            f"CONNECTOR_TOKEN must be at least {MIN_TOKEN_LENGTH} characters. "
            "Generate one with: openssl rand -hex 32"
        )
    if http and connector_token == uisp_token:
        raise ConfigError("CONNECTOR_TOKEN must not be the same as UISP_TOKEN")

    ca_file = env.get("UISP_CA_FILE", "").strip() or None
    if ca_file and not Path(ca_file).is_file():
        raise ConfigError("UISP_CA_FILE does not exist")

    try:
        port = int(env.get("CONNECTOR_PORT", "8080"))
    except ValueError:
        raise ConfigError("CONNECTOR_PORT must be a number") from None

    hosts = tuple(h.strip() for h in env.get("CONNECTOR_ALLOWED_HOSTS", "").split(",") if h.strip())
    if any(h == "*" for h in hosts):
        raise ConfigError("CONNECTOR_ALLOWED_HOSTS must list real host names, not *")

    return Config(
        api_base=_api_base(env.get("UISP_URL", "")),
        uisp_token=uisp_token,
        connector_token=connector_token,
        ca_file=ca_file,
        enable_writes=env.get("ENABLE_WRITES", "").strip().lower() == "true",
        # Never empty: uvicorn would take that to mean every network interface.
        host=env.get("CONNECTOR_HOST", "").strip() or "127.0.0.1",
        port=port,
        allowed_hosts=hosts,
    )
