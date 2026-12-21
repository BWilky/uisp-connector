"""What each tool does. Returns hand-picked fields only, never raw UISP objects."""

from __future__ import annotations

import asyncio
import logging
import re
import secrets
import time
from typing import Any

import anyio

from .client import UispClient, UispError, check_uuid

audit = logging.getLogger("uisp_connector.audit")

MAC_TABLE_LIMIT = 2000
MAX_SWITCHES = 80
CONFIRM_SECONDS = 300
RESTORE_ATTEMPTS = 6
SWITCH_TYPES = {
    "eswitch", "uisps", "toughSwitch", "uispr", "uisprlxc", "erouter", "epower", "uispp", "express",
}


def norm_mac(value: Any) -> str:
    digits = re.sub(r"[^0-9a-f]", "", str(value or "").lower())
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2)) if len(digits) == 12 else ""


def _d(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _ip(device: dict) -> str | None:
    ip = device.get("ipAddress") or _d(device.get("identification")).get("ip")
    return str(ip).split("/")[0] if ip else None


def device_row(device: dict) -> dict:
    ident, over = _d(device.get("identification")), _d(device.get("overview"))
    return {
        "id": ident.get("id"),
        "name": ident.get("displayName") or ident.get("name") or ident.get("hostname"),
        "model": ident.get("modelName") or ident.get("model"),
        "type": ident.get("type"),
        "role": ident.get("role"),
        "status": over.get("status") or ident.get("status"),
        "ip": _ip(device),
        "mac": norm_mac(ident.get("mac")) or None,
        "firmware": ident.get("firmwareVersion"),
        "site": _d(ident.get("site")).get("name"),
    }


def port_row(iface: dict) -> dict:
    ident, status, stats = (_d(iface.get(k)) for k in ("identification", "status", "statistics"))
    poe = _d(iface.get("poe"))
    return {
        "port": ident.get("name"),
        "label": ident.get("description"),
        "enabled": iface.get("enabled"),
        "plugged_in": status.get("plugged"),
        "speed": status.get("currentSpeed") or status.get("description"),
        "poe_output": poe.get("output"),
        "poe_options": poe.get("capacities"),
        "poe_power": stats.get("poePower"),
        "connected_mac": norm_mac(ident.get("connectedMac")) or None,
        "errors": stats.get("errors"),
        "dropped": stats.get("dropped"),
    }


class Service:
    def __init__(self, client: UispClient):
        self.client = client
        self._pending: dict[str, tuple[tuple, float]] = {}
        self._write_lock = asyncio.Lock()

    # -- reads ---------------------------------------------------------------
    async def status(self) -> dict:
        version, devices = await asyncio.gather(self.client.version(), self.client.devices())
        counts: dict[str, int] = {}
        for row in map(device_row, devices):
            key = str(row["status"] or "unknown")
            counts[key] = counts.get(key, 0) + 1
        return {"uisp_version": _d(version).get("version"), "devices": len(devices), "by_status": counts}

    async def list_devices(self, search: str | None, site: str | None, status: str | None, limit: int) -> dict:
        rows = [device_row(d) for d in await self.client.devices()]
        if search:
            mac, text = norm_mac(search), search.lower().strip()
            rows = [
                r for r in rows
                if (mac and r["mac"] == mac)
                or any(text in str(r[k] or "").lower() for k in ("id", "name", "model", "ip", "mac"))
            ]
        if site:
            rows = [r for r in rows if site.lower() in str(r["site"] or "").lower()]
        if status:
            rows = [r for r in rows if str(r["status"] or "").lower() == status.lower()]
        return {"total": len(rows), "devices": rows[:limit]}

    async def get_device(self, device_id: str) -> dict:
        device = await self.client.device(device_id)
        over = _d(device.get("overview"))
        extra = ("uptime", "cpu", "ram", "temperature", "signal", "outageScore", "lastSeen")
        uplink = _d(device.get("uplinkDevice"))
        return {
            **device_row(device),
            **{k: over.get(k) for k in extra},
            "uplink_device": _d(uplink.get("identification")).get("name"),
        }

    async def list_ports(self, device_id: str) -> dict:
        return {"ports": [port_row(i) for i in await self.client.interfaces(device_id)]}

    async def find_mac(self, mac: str) -> dict:
        """Which port is a MAC on? Fewest MACs on the port = closest to the device."""
        wanted = norm_mac(mac)
        if not wanted:
            raise UispError("Give a full MAC address, e.g. 00:00:5e:00:53:af")
        devices = [device_row(d) for d in await self.client.devices()]
        switches = [d for d in devices if d["type"] in SWITCH_TYPES and d["id"]]
        gate = asyncio.Semaphore(5)
        failed: list[str] = []

        async def look(device: dict) -> list[dict]:
            try:
                async with gate:
                    table = await self.client.mac_table(device["id"], MAC_TABLE_LIMIT)
            except UispError:
                failed.append(str(device["name"]))
                return []
            on_port: dict[str, set[str]] = {}
            for entry in table:
                on_port.setdefault(str(entry.get("interfaceId")), set()).add(norm_mac(entry.get("mac")))
            return [
                {"device": device["name"], "device_id": device["id"], "port": port, "macs_on_port": len(macs)}
                for port, macs in on_port.items() if wanted in macs
            ]

        found = await asyncio.gather(*(look(d) for d in switches[:MAX_SWITCHES]))
        hits = sorted((h for group in found for h in group), key=lambda h: h["macs_on_port"])
        return {
            "mac": wanted,
            "is_uisp_device": next((d for d in devices if d["mac"] == wanted), None),
            "seen_on": hits,
            "switches_checked": min(len(switches), MAX_SWITCHES) - len(failed),
            "switches_not_checked": failed + [str(d["name"]) for d in switches[MAX_SWITCHES:]],
        }

    async def list_sites(self, search: str | None, limit: int) -> dict:
        rows = []
        for site in await self.client.sites():
            ident = _d(site.get("identification"))
            rows.append({"id": site.get("id") or ident.get("id"), "name": ident.get("name"),
                         "type": ident.get("type"), "status": ident.get("status")})
        if search:
            rows = [r for r in rows if search.lower() in str(r["name"] or "").lower()]
        return {"total": len(rows), "sites": rows[:limit]}

    async def list_outages(self, ongoing_only: bool, limit: int) -> dict:
        items = await self.client.outages(limit, True if ongoing_only else None)
        return {"outages": [
            {"device": _d(o.get("device")).get("name"), "site": _d(o.get("site")).get("name"), "type": o.get("type"),
             "start": o.get("startTimestamp"), "end": o.get("endTimestamp"), "ongoing": o.get("inProgress")}
            for o in items
        ]}

    async def list_logs(self, hours: int, level: str | None, device_id: str | None, search: str | None, limit: int) -> dict:
        items = await self.client.logs(limit, hours * 3_600_000, level, device_id, search)
        return {"logs": [
            {"time": e.get("timestamp"), "level": e.get("level"), "message": str(e.get("message") or "")[:500],
             "device": _d(e.get("device")).get("name"), "site": _d(e.get("site")).get("name")}
            for e in items
        ]}

    # -- writes: preview first, then the exact same call with a one-use code ---
    def _issue(self, action: tuple) -> str:
        now = time.monotonic()
        self._pending = {c: p for c, p in self._pending.items() if p[1] > now}
        if len(self._pending) >= 50:
            raise UispError("Too many unconfirmed actions; wait a few minutes")
        code = secrets.token_urlsafe(9)
        self._pending[code] = (action, now + CONFIRM_SECONDS)
        return code

    def _redeem(self, code: str, action: tuple) -> None:
        saved = self._pending.pop(code, None)
        if not saved or saved[0] != action or saved[1] <= time.monotonic():
            raise UispError("That confirmation code is wrong, used, or expired. Ask for a new preview.")

    async def restart_device(self, device_id: str, code: str | None) -> dict:
        device_id = check_uuid(device_id).lower()
        action = ("restart", device_id)
        if not code:
            row = device_row(await self.client.device(device_id))
            return self._preview(action, f"Restart {row['name']} ({row['model']}, {row['ip']}). "
                                 "Everything connected through it goes offline while it reboots.", device=row)
        self._redeem(code, action)
        async with self._write_lock:
            audit.warning("restart device=%s", device_id)
            await self.client.restart_device(device_id)
        return {"done": True, "message": "UISP accepted the restart."}

    async def cycle_poe(self, device_id: str, port: str, off_seconds: int, code: str | None) -> dict:
        device_id = check_uuid(device_id).lower()
        if not 3 <= off_seconds <= 30:
            raise UispError("off_seconds must be between 3 and 30")
        device, iface = await asyncio.gather(self.client.device(device_id), self.client.interface(device_id, port))
        output = _d(iface.get("poe")).get("output")
        if _d(iface.get("identification")).get("name") != port:
            raise UispError("UISP returned a different port than the one asked for")
        if not output:
            raise UispError("That port does not support PoE")
        if output == "off":
            raise UispError("PoE is already off on that port")
        if output == "pthru":
            raise UispError("That port uses PoE passthrough, which this tool does not change")
        if port == _d(device.get("identification")).get("wanInterfaceId"):
            raise UispError("That port is the device's own uplink; cutting it could strand the device")

        action = ("poe", device_id, port, off_seconds, output)
        name = device_row(device)["name"]
        if not code:
            try:
                table = await self.client.mac_table(device_id, MAC_TABLE_LIMIT)
                macs: Any = sorted({norm_mac(e.get("mac")) for e in table if str(e.get("interfaceId")) == port})[:20]
            except UispError:
                macs = "unknown (could not read the MAC table)"
            return self._preview(action, f"Turn PoE off for {off_seconds}s on {name} port {port}, then back to {output}. "
                                 "Whatever it powers will reboot.", port=port_row(iface), macs_behind_port=macs)

        self._redeem(code, action)
        async with self._write_lock:
            # Finish and restore power even if the caller disconnects part-way.
            with anyio.CancelScope(shield=True):
                return await self._cycle(device_id, port, iface, output, off_seconds, str(name))

    async def _cycle(self, device_id: str, port: str, iface: dict, output: str, seconds: int, name: str) -> dict:
        audit.warning("poe off device=%s port=%s restore_to=%s seconds=%d", device_id, port, output, seconds)
        off_error = None
        try:
            await self.client.set_poe(device_id, port, iface, "off")
            await asyncio.sleep(seconds)
        except UispError as exc:
            off_error = str(exc)  # it may still have applied, so always restore
        if not await self._restore(device_id, port, iface, output):
            audit.error("POE NOT RESTORED device=%s port=%s restore_to=%s", device_id, port, output)
            raise UispError(f"URGENT: could not confirm PoE came back on {name} port {port}. "
                            f"Set it to {output} by hand in UISP now.")
        audit.warning("poe restored device=%s port=%s", device_id, port)
        if off_error:
            raise UispError(f"PoE may not have been cycled: {off_error}. The port is set to {output}.")
        return {"done": True, "message": f"PoE on {name} port {port} was cycled and is back to {output}."}

    async def _restore(self, device_id: str, port: str, iface: dict, output: str) -> bool:
        for attempt in range(RESTORE_ATTEMPTS):
            try:
                await self.client.set_poe(device_id, port, iface, output)
                if _d((await self.client.interface(device_id, port)).get("poe")).get("output") == output:
                    return True
            except UispError as exc:
                audit.warning("poe restore attempt %d failed: %s", attempt + 1, exc)
            await asyncio.sleep(min(2**attempt, 10))
        return False

    def _preview(self, action: tuple, summary: str, **details: Any) -> dict:
        return {"done": False, "preview": summary, **details, "confirmation_code": self._issue(action),
                "next_step": "Show this preview to the user. Only after they agree, call again with the same "
                             "arguments plus confirmation_code. It works once and expires in 5 minutes."}

