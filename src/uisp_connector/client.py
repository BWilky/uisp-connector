"""The only code that talks to UISP.

Every path is assembled from separately validated segments, so an ID supplied
by a caller can never reach a different endpoint.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import ssl
from typing import Any
from urllib.parse import quote

import certifi
import httpx

from .config import PORT_RE, UUID_RE, Config

MAX_RESPONSE_BYTES = 20 * 1024 * 1024
READ_ATTEMPTS = 3
# Shared by every call. Without it a burst of lookups overfills httpx's 100-connection pool, and requests
# cancelled while queued there leave dead slots behind until nothing gets through.
MAX_CONCURRENT_READS = 10


class UispError(Exception):
    """A failure whose message is safe to show to the caller."""


class Refused(UispError):
    """UISP answered with a clear no, so the request changed nothing."""


def tls_context(ca_file: str | None) -> ssl.SSLContext:
    """Certificate and host-name checks are always on. A private UISP certificate needs UISP_CA_FILE."""
    if ca_file:
        context = ssl.create_default_context(cafile=ca_file)
        # Python 3.13 also checks how a certificate is laid out, which many home-made authorities fail
        # (no key identifiers, constraints not marked critical). Signature, dates and host name are still checked.
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        return context
    context = ssl.create_default_context()
    context.load_verify_locations(certifi.where())  # some Python builds come with no list of public authorities
    return context


def _certificate_reason(exc: BaseException | None) -> str | None:
    for _ in range(10):
        if exc is None:
            return None
        if isinstance(exc, ssl.SSLCertVerificationError):
            return (exc.verify_message or "not trusted").rstrip(".")
        exc = exc.__cause__ or exc.__context__
    return None


def check_uuid(value: str) -> str:
    if not UUID_RE.fullmatch(value):
        raise UispError("That is not a valid UISP ID")
    return value


def check_port(value: str) -> str:
    if not PORT_RE.fullmatch(value) or ".." in value:
        raise UispError("That is not a valid port name")
    return value


class UispClient:
    def __init__(self, config: Config, transport: httpx.AsyncBaseTransport | None = None):
        self._base = config.api_base
        self._reads = asyncio.Semaphore(MAX_CONCURRENT_READS)
        self._http = httpx.AsyncClient(
            headers={"x-auth-token": config.uisp_token, "accept": "application/json"},
            timeout=httpx.Timeout(20.0, connect=5.0),
            verify=tls_context(config.ca_file),
            follow_redirects=False,  # a redirect would carry the token elsewhere
            trust_env=False,
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _send(self, method: str, segments: tuple[str, ...], **kwargs: Any) -> Any:
        if any(s in ("", ".", "..") for s in segments):
            raise UispError("Invalid request path")
        url = self._base + "".join("/" + quote(s, safe="") for s in segments)
        body = bytearray()
        try:
            async with self._http.stream(method, url, **kwargs) as resp:
                async for chunk in resp.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise UispError("UISP sent too much data; narrow the request")
                status = resp.status_code
        except httpx.TimeoutException:
            raise _Unavailable("UISP did not answer in time") from None
        except httpx.HTTPError as exc:
            reason = _certificate_reason(exc) or ("not trusted" if "CERTIFICATE" in str(exc) else None)
            if reason:
                raise _Unavailable(f"Could not connect to UISP: its certificate was refused ({reason}). "
                                   "See UISP_CA_FILE in the README") from None
            raise _Unavailable("Could not connect to UISP") from None

        if status in (401, 403):
            raise Refused("UISP refused the request: the API token is wrong or lacks permission")
        if status == 404:
            raise Refused("UISP has no such item")
        if status == 429 or status >= 500:
            raise _Unavailable(f"UISP returned an error (HTTP {status})")
        if status >= 300:
            raise Refused(f"UISP rejected the request (HTTP {status})")
        if not body:
            return None
        try:
            return json.loads(body)
        except ValueError:
            raise UispError("UISP sent a reply that is not JSON; check UISP_URL") from None

    async def get(self, *segments: str, params: dict[str, Any] | None = None, queue: bool = True) -> Any:
        """Reads are retried. Writes never are, except where a caller does so on purpose.
        queue=False skips the shared limit."""
        clean = {k: v for k, v in (params or {}).items() if v is not None}
        for attempt in range(READ_ATTEMPTS):
            try:
                async with self._reads if queue else contextlib.nullcontext():
                    return await self._send("GET", segments, params=clean)
            except _Unavailable:
                if attempt == READ_ATTEMPTS - 1:
                    raise
                await asyncio.sleep(0.5 * 2**attempt)
        raise AssertionError("unreachable")

    # -- reads ---------------------------------------------------------------
    async def version(self) -> Any:
        return await self.get("nms", "version")

    async def devices(self) -> list[dict]:
        return _rows(await self.get("devices"))

    async def device(self, device_id: str) -> dict:
        return _obj(await self.get("devices", check_uuid(device_id)))

    async def interfaces(self, device_id: str) -> list[dict]:
        return _rows(await self.get("devices", check_uuid(device_id), "interfaces"))

    async def interface(self, device_id: str, port: str) -> dict:
        # Used while a port's PoE is off, so it must not wait behind a pile of lookups.
        path = ("devices", check_uuid(device_id), "interfaces", check_port(port))
        return _obj(await self.get(*path, queue=False))

    async def mac_table(self, device_id: str, page_size: int, max_pages: int) -> tuple[list[dict], bool]:
        """The MAC table, and whether all of it was read."""
        rows: list[dict] = []
        previous = None
        for page in range(1, max_pages + 1):
            params = {"count": page_size, "page": page}
            batch = _rows(_obj(await self.get("devices", check_uuid(device_id), "mac-table", params=params)).get("macTable"))
            if batch == previous:  # UISP ignored the page number, so the rest cannot be read
                return rows, False
            rows += batch
            if len(batch) != page_size:  # a short page is the last; a longer one means UISP sent everything
                return rows, True
            previous = batch
        return rows, False

    async def sites(self) -> list[dict]:
        return _rows(await self.get("sites"))

    async def outages(self, limit: int, in_progress: bool | None) -> list[dict]:
        flag = None if in_progress is None else str(in_progress).lower()
        return _rows(_obj(await self.get("outages", params={"count": limit, "page": 1, "inProgress": flag})).get("items"))

    async def logs(self, limit: int, period_ms: int, level: str | None, device_id: str | None, query: str | None) -> list[dict]:
        params = {
            "count": limit, "page": 1, "period": period_ms, "level": level,
            "deviceId": check_uuid(device_id) if device_id else None, "query": query or None,
        }
        return _rows(_obj(await self.get("logs", params=params)).get("items"))

    # -- the only two writes this connector can make --------------------------
    async def restart_device(self, device_id: str) -> None:
        await self._send("POST", ("devices", check_uuid(device_id), "restart"))

    async def set_poe(self, device_id: str, port: str, interface: dict, output: str) -> None:
        body = {**interface, "poe": {**interface["poe"], "output": output}}
        await self._send("PUT", ("devices", check_uuid(device_id), "interfaces", check_port(port)), json=body)


class _Unavailable(UispError):
    """Temporary failure; reads may be retried."""


def _rows(value: Any) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _obj(value: Any) -> dict:
    return value if isinstance(value, dict) else {}
