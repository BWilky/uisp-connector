import asyncio
import copy
import json

import anyio
import httpx
import pytest

from uisp_connector import service as service_module
from uisp_connector.client import UispClient, UispError
from uisp_connector.config import Config, ConfigError, load_config
from uisp_connector.server import build_app, build_server
from uisp_connector.service import Service

SW = "11111111-2222-3333-4444-555555555555"
CORE = "aaaaaaaa-2222-3333-4444-555555555555"
AP = "00:00:5e:00:53:af"
TOKEN = "t" * 40
ENV = {"UISP_URL": "https://uisp.test", "UISP_TOKEN": "uisp-secret", "CONNECTOR_TOKEN": TOKEN}
CONFIG = Config(api_base="https://uisp.test/nms/api/v2.1", uisp_token="uisp-secret", connector_token=TOKEN)


def device(id_, name, mac):
    return {"identification": {"id": id_, "name": name, "type": "uisps", "mac": mac, "wanInterfaceId": "0/8",
                               "site": {"name": "Site A"}},
            "overview": {"status": "active"}, "ipAddress": "192.0.2.9/24", "secretKey": "do-not-leak"}


class FakeUisp:
    def __init__(self):
        self.requests, self.fail_puts, self.raise_puts = [], 0, 0
        self.devices = [device(SW, "Edge-Switch", "00:00:5e:00:53:10"), device(CORE, "Core", "00:00:5e:00:53:01")]
        self.ports = {
            "0/1": {"identification": {"name": "0/1"}, "enabled": True, "poe": {"output": "48v", "capacities": ["off", "48v"]}},
            "0/2": {"identification": {"name": "0/2"}, "poe": {"output": "off"}},
            "0/3": {"identification": {"name": "0/3"}},
            "0/8": {"identification": {"name": "0/8"}, "poe": {"output": "48v"}},
        }
        self.macs = {SW: [("0/1", AP)], CORE: [("0/5", AP), ("0/5", "00:00:00:00:00:01"), ("0/5", "00:00:00:00:00:02")]}

    @property
    def writes(self):
        return [r for r in self.requests if r.method != "GET"]

    @property
    def poe_history(self):
        return [json.loads(r.content)["poe"]["output"] for r in self.writes if r.method == "PUT"]

    def __call__(self, request):
        self.requests.append(request)
        assert request.headers["x-auth-token"] == "uisp-secret"
        parts = request.url.raw_path.decode().split("?")[0].removeprefix("/nms/api/v2.1/").split("/")
        parts = [httpx.URL("http://x/" + p).path[1:] for p in parts]
        ok = lambda body: httpx.Response(200, json=body)
        match parts:
            case ["nms", "version"]: return ok({"version": "2.4.200"})
            case ["devices"]: return ok(self.devices)
            case ["devices", _, "restart"]: return ok({"result": True, "message": ""})
            case ["devices", id_, "mac-table"]:
                return ok({"macTable": [{"interfaceId": p, "mac": m} for p, m in self.macs[id_]]})
            case ["devices", _, "interfaces"]: return ok(list(self.ports.values()))
            case ["devices", _, "interfaces", port] if request.method == "GET":
                return ok(self.ports[port]) if port in self.ports else httpx.Response(404)
            case ["devices", _, "interfaces", port]:
                if self.raise_puts:
                    self.raise_puts -= 1
                    raise httpx.ReadTimeout("slow")
                if self.fail_puts and json.loads(request.content)["poe"]["output"] != "off":
                    self.fail_puts -= 1
                    return httpx.Response(502)
                self.ports[port] = json.loads(request.content)
                return ok(self.ports[port])
            case ["devices", id_]: return ok(next(d for d in self.devices if d["identification"]["id"] == id_))
        return httpx.Response(404)


@pytest.fixture
def uisp():
    return FakeUisp()


@pytest.fixture
def svc(uisp, monkeypatch):
    real = asyncio.sleep
    monkeypatch.setattr(service_module.asyncio, "sleep", lambda s: real(0))
    return Service(UispClient(CONFIG, httpx.MockTransport(uisp)))


def run(coro):
    return asyncio.run(coro)


# -- configuration refuses unsafe settings -----------------------------------
@pytest.mark.parametrize("change", [
    {"UISP_URL": "http://uisp.test"}, {"UISP_URL": "https://a:b@uisp.test"}, {"UISP_URL": "https://uisp.test/x"},
    {"UISP_URL": ""}, {"UISP_TOKEN": ""}, {"CONNECTOR_TOKEN": ""}, {"CONNECTOR_TOKEN": "short"},
    {"UISP_TOKEN": TOKEN}, {"CONNECTOR_ALLOWED_HOSTS": "*"}, {"UISP_CA_FILE": "/nope"},
])
def test_unsafe_config_is_refused(change):
    with pytest.raises(ConfigError):
        load_config({**ENV, **change})


def test_defaults_are_safe_and_secrets_hidden():
    config = load_config(ENV)
    assert (config.host, config.enable_writes) == ("127.0.0.1", False)
    assert "uisp-secret" not in repr(config) and TOKEN not in repr(config)


# -- IDs cannot reach other endpoints ----------------------------------------
@pytest.mark.parametrize("bad", ["../vault/x/credentials", "..", "", f"{SW}/../../vault", f"{SW}\n", "%2e%2e", f"{SW}?a=b"])
def test_crafted_ids_never_leave_the_connector(svc, uisp, bad):
    for call in (svc.get_device(bad), svc.list_ports(bad), svc.restart_device(bad, None), svc.cycle_poe(bad, "0/1", 5, None)):
        with pytest.raises(UispError):
            run(call)
    assert uisp.requests == []


@pytest.mark.parametrize("bad", ["../../restart", "..", "", "0/1?x=1", "0/1\n", "a%2fb"])
def test_crafted_ports_are_refused(svc, uisp, bad):
    with pytest.raises(UispError):
        run(svc.cycle_poe(SW, bad, 5, None))
    assert not uisp.writes and not any("interfaces" in str(r.url) for r in uisp.requests)


def test_port_slash_is_encoded(svc, uisp):
    run(svc.cycle_poe(SW, "0/1", 5, None))
    assert any(b"interfaces/0%2F1" in r.url.raw_path for r in uisp.requests)


# -- reads --------------------------------------------------------------------
def test_find_mac_puts_closest_port_first(svc):
    result = run(svc.find_mac("00005E0053AF"))
    assert [(h["device"], h["port"], h["macs_on_port"]) for h in result["seen_on"]] == [("Edge-Switch", "0/1", 1), ("Core", "0/5", 3)]


def test_unlisted_fields_are_not_returned(svc):
    assert "do-not-leak" not in json.dumps([run(svc.get_device(SW)), run(svc.list_devices(None, None, None, 50))])


def test_search_by_mac_any_format(svc):
    assert run(svc.list_devices("00-00-5E-00-53-10", None, None, 5))["devices"][0]["name"] == "Edge-Switch"


@pytest.mark.parametrize("status,calls", [(503, 3), (401, 1), (302, 1)])
def test_retry_and_redirect_rules(status, calls, monkeypatch):
    seen = []
    def handler(request):
        seen.append(request)
        return httpx.Response(status, headers={"location": "https://evil.test/"})
    monkeypatch.setattr("uisp_connector.client.asyncio.sleep", lambda s, r=asyncio.sleep: r(0))
    with pytest.raises(UispError) as err:
        run(UispClient(CONFIG, httpx.MockTransport(handler)).devices())
    assert len(seen) == calls and all(r.url.host == "uisp.test" for r in seen)
    assert "uisp-secret" not in str(err.value)


# -- writes -------------------------------------------------------------------
def test_preview_changes_nothing(svc, uisp):
    preview = run(svc.cycle_poe(SW, "0/1", 5, None))
    assert preview["done"] is False and preview["macs_behind_port"] == [AP]
    run(svc.restart_device(SW, None))
    assert uisp.writes == []


def test_cycle_restores_original_output(svc, uisp):
    before = copy.deepcopy(uisp.ports["0/1"])
    code = run(svc.cycle_poe(SW, "0/1", 5, None))["confirmation_code"]
    assert run(svc.cycle_poe(SW, "0/1", 5, code))["done"]
    assert uisp.poe_history == ["off", "48v"] and uisp.ports["0/1"] == before


def test_code_is_single_use_and_bound_to_the_action(svc, uisp):
    code = run(svc.restart_device(SW, None))["confirmation_code"]
    for call in (lambda: svc.restart_device(CORE, code), lambda: svc.restart_device(SW, code), lambda: svc.restart_device(SW, "guess")):
        with pytest.raises(UispError):
            run(call())
    assert uisp.writes == []
    code = run(svc.restart_device(SW, None))["confirmation_code"]
    run(svc.restart_device(SW, code))
    with pytest.raises(UispError):
        run(svc.restart_device(SW, code))
    assert len(uisp.writes) == 1


def test_code_expires(svc, uisp, monkeypatch):
    code = run(svc.restart_device(SW, None))["confirmation_code"]
    later = service_module.time.monotonic() + 301
    monkeypatch.setattr(service_module.time, "monotonic", lambda: later)
    with pytest.raises(UispError):
        run(svc.restart_device(SW, code))
    assert uisp.writes == []


@pytest.mark.parametrize("port", ["0/2", "0/3", "0/8", "0/9"])
def test_unsafe_ports_are_refused(svc, uisp, port):  # already off, no PoE, uplink, missing
    with pytest.raises(UispError):
        run(svc.cycle_poe(SW, port, 5, None))
    assert uisp.writes == []


def test_restore_retries_through_errors(svc, uisp):
    uisp.fail_puts = 3
    code = run(svc.cycle_poe(SW, "0/1", 5, None))["confirmation_code"]
    assert run(svc.cycle_poe(SW, "0/1", 5, code))["done"]
    assert uisp.ports["0/1"]["poe"]["output"] == "48v"


def test_failed_restore_is_loud(svc, uisp):
    uisp.fail_puts = 99
    code = run(svc.cycle_poe(SW, "0/1", 5, None))["confirmation_code"]
    with pytest.raises(UispError, match="URGENT"):
        run(svc.cycle_poe(SW, "0/1", 5, code))


def test_timeout_turning_off_still_restores(svc, uisp):
    uisp.raise_puts = 1
    code = run(svc.cycle_poe(SW, "0/1", 5, None))["confirmation_code"]
    with pytest.raises(UispError, match="may not have been cycled"):
        run(svc.cycle_poe(SW, "0/1", 5, code))
    assert uisp.poe_history[-1] == "48v" and uisp.ports["0/1"]["poe"]["output"] == "48v"


def test_disconnect_mid_cycle_still_restores(uisp, monkeypatch):
    async def go():
        svc = Service(UispClient(CONFIG, httpx.MockTransport(uisp)))
        code = (await svc.cycle_poe(SW, "0/1", 3, None))["confirmation_code"]
        real = asyncio.sleep
        monkeypatch.setattr(service_module.asyncio, "sleep", lambda s: real(0.1))
        with anyio.move_on_after(0.03):
            await svc.cycle_poe(SW, "0/1", 3, code)
    run(go())
    assert uisp.poe_history == ["off", "48v"]


# -- server surface -----------------------------------------------------------
def test_write_tools_absent_by_default(uisp):
    async def names(config):
        return {t.name for t in await build_server(config, UispClient(config, httpx.MockTransport(uisp))).list_tools()}
    base = run(names(CONFIG))
    on = run(names(Config(**{**CONFIG.__dict__, "enable_writes": True})))
    assert on - base == {"uisp_restart_device", "uisp_cycle_poe"} and len(base) == 8


@pytest.mark.parametrize("headers,status", [
    ({}, 401), ({"authorization": "Bearer wrong"}, 401), ({"authorization": TOKEN}, 401),
    ({"authorization": f"Bearer {TOKEN}", "host": "evil.test"}, 421),
    ({"authorization": f"Bearer {TOKEN}"}, 200),
])
def test_http_access(uisp, headers, status):
    app = build_app(CONFIG, UispClient(CONFIG, httpx.MockTransport(uisp)))
    async def go():
        async with app.app.router.lifespan_context(app.app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://127.0.0.1:8080") as http:
                health = await http.get("/healthz")
                resp = await http.post("/mcp", headers={"accept": "application/json, text/event-stream", **headers},
                                       json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
                return health.status_code, resp.status_code
    assert run(go()) == (200, status)
