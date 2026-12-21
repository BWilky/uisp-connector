import asyncio
import copy
import datetime
import http.server
import json
import os
import signal
import ssl
import sys
import threading

import anyio
import httpx
import pytest

from uisp_connector import __main__ as main_module
from uisp_connector import client as client_module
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
        self.requests, self.fail_puts, self.raise_puts, self.refuse_puts = [], 0, 0, False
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
                count, page = int(request.url.params["count"]), int(request.url.params["page"])
                rows = self.macs[id_][(page - 1) * count : page * count]
                return ok({"macTable": [{"interfaceId": p, "mac": m} for p, m in rows]})
            case ["devices", _, "interfaces"]: return ok(list(self.ports.values()))
            case ["devices", _, "interfaces", port] if request.method == "GET":
                return ok(self.ports[port]) if port in self.ports else httpx.Response(404)
            case ["devices", _, "interfaces", port]:
                if self.refuse_puts:
                    return httpx.Response(403)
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


def test_blank_host_stays_local():  # an empty host would make uvicorn listen on every interface
    assert load_config({**ENV, "CONNECTOR_HOST": " "}).host == "127.0.0.1"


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


def test_find_mac_reads_every_page(svc, monkeypatch):
    monkeypatch.setattr(service_module, "MAC_TABLE_PAGE", 2)
    result = run(svc.find_mac(AP))
    assert [(h["device"], h["macs_on_port"]) for h in result["seen_on"]] == [("Edge-Switch", 1), ("Core", 3)]
    assert result["mac_tables_cut_short"] == []


def test_find_mac_says_when_a_table_was_cut_short(svc, monkeypatch):
    monkeypatch.setattr(service_module, "MAC_TABLE_PAGE", 2)
    monkeypatch.setattr(service_module, "MAC_TABLE_MAX_PAGES", 1)
    assert run(svc.find_mac(AP))["mac_tables_cut_short"] == ["Core"]


def test_device_health_uses_uisp_field_names(svc, uisp):  # names confirmed against UISP 3.1
    uisp.devices[0]["overview"].update({"uptime": 60, "cpu": 5, "ram": 40, "temperature": 57, "signal": -53, "linkOutageScore": 0.99})
    health = run(svc.get_device(SW))
    assert (health["uptime"], health["temperature"], health["signal"], health["linkOutageScore"]) == (60, 57, -53, 0.99)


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


def test_refused_cycle_says_nothing_changed(svc, uisp):  # e.g. a read-only UISP token
    code = run(svc.cycle_poe(SW, "0/1", 5, None))["confirmation_code"]
    uisp.refuse_puts = True
    with pytest.raises(UispError, match="Nothing was changed") as err:
        run(svc.cycle_poe(SW, "0/1", 5, code))
    assert "URGENT" not in str(err.value) and len(uisp.writes) == 1
    assert uisp.ports["0/1"]["poe"]["output"] == "48v"


def test_edit_made_during_cycle_is_kept(uisp, monkeypatch):
    real = asyncio.sleep

    async def edit_then_sleep(seconds):
        uisp.ports["0/1"]["identification"]["description"] = "edited in UISP"
        await real(0)

    monkeypatch.setattr(service_module.asyncio, "sleep", edit_then_sleep)
    svc = Service(UispClient(CONFIG, httpx.MockTransport(uisp)))
    code = run(svc.cycle_poe(SW, "0/1", 5, None))["confirmation_code"]
    assert run(svc.cycle_poe(SW, "0/1", 5, code))["done"]
    assert uisp.ports["0/1"]["identification"]["description"] == "edited in UISP"
    assert uisp.ports["0/1"]["poe"]["output"] == "48v"


def test_port_changed_while_waiting_is_not_cycled(svc, uisp):
    async def go():
        code = (await svc.cycle_poe(SW, "0/1", 5, None))["confirmation_code"]
        async with svc._write_lock:  # another write is in progress
            waiting = asyncio.ensure_future(svc.cycle_poe(SW, "0/1", 5, code))
            while not svc._write_lock._waiters:
                await asyncio.sleep(0)
            uisp.ports["0/1"]["poe"]["output"] = "24v"
        await waiting

    with pytest.raises(UispError, match="changed"):
        run(go())
    assert uisp.writes == []


# -- certificates ---------------------------------------------------------------
@pytest.fixture
def https_uisp(tmp_path):
    """A real HTTPS server whose certificate comes from a home-made authority.

    The certificate has no authority key identifier, as many home-made ones don't.
    Python 3.13's strict mode refuses that even when the authority is trusted.
    """
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    now = datetime.datetime.now(datetime.timezone.utc)

    def certificate(subject, public_key, signer, *extensions):
        builder = (x509.CertificateBuilder()
                   .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, subject)]))
                   .issuer_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test authority")]))
                   .public_key(public_key).serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1)))
        for extension, critical in extensions:
            builder = builder.add_extension(extension, critical)
        return builder.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_file, cert_file, key_file = tmp_path / "ca.pem", tmp_path / "cert.pem", tmp_path / "key.pem"
    ca_file.write_bytes(certificate(
        "Test authority", ca_key.public_key(), ca_key, (x509.BasicConstraints(ca=True, path_length=None), True),
        (x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)))
    cert_file.write_bytes(certificate(
        "localhost", key.public_key(), ca_key, (x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"version": "9.9"}'
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert_file, key_file)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], str(ca_file)
    server.shutdown()
    server.server_close()


def tls_config(host, port, ca_file):
    return Config(api_base=f"https://{host}:{port}/nms/api/v2.1", uisp_token="uisp-secret", ca_file=ca_file)


def test_certificate_from_authority_in_ca_file_is_accepted(https_uisp):
    port, ca = https_uisp
    assert run(UispClient(tls_config("localhost", port, ca)).version()) == {"version": "9.9"}


@pytest.mark.parametrize("host,ca,reason", [
    ("localhost", False, "issuer"),    # authority not in UISP_CA_FILE: still refused
    ("127.0.0.1", True, "127.0.0.1"),  # trusted authority, wrong host name: still refused
])
def test_certificate_errors_give_the_reason(https_uisp, monkeypatch, host, ca, reason):
    port, ca_file = https_uisp
    monkeypatch.setattr("uisp_connector.client.asyncio.sleep", lambda s, r=asyncio.sleep: r(0))
    with pytest.raises(UispError, match=reason):
        run(UispClient(tls_config(host, port, ca_file if ca else None)).version())


def test_tls_checks_stay_on_and_public_authorities_are_always_known(https_uisp):
    for context in (client_module.tls_context(None), client_module.tls_context(https_uisp[1])):
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert client_module.tls_context(None).verify_flags & ssl.VERIFY_X509_STRICT
    assert client_module.tls_context(None).cert_store_stats()["x509_ca"] > 100  # even where Python ships no CA store


# -- stopping -------------------------------------------------------------------
@pytest.mark.skipif(sys.platform == "win32", reason="no signal handlers on the event loop on Windows")
@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_stop_signal_in_stdio_mode_waits_for_a_write_in_flight(uisp, sig):
    events = []
    svc = Service(UispClient(CONFIG, httpx.MockTransport(uisp)))

    async def serve():
        async def cycle():
            async with svc._write_lock:
                with anyio.CancelScope(shield=True):
                    await asyncio.sleep(0.2)
                    events.append("power restored")

        async with anyio.create_task_group() as group:
            group.start_soon(cycle)
            await asyncio.sleep(0.05)
            os.kill(os.getpid(), sig)
            await asyncio.sleep(30)
            events.append("carried on serving")

    main_module.run_stdio(serve, svc.wait_for_writes, exit_now=lambda code: events.append(f"exit {code}"))
    assert events == ["power restored", "exit 0"]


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
