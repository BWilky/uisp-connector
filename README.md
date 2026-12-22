# UISP connector

A small MCP server that lets Claude read a Ubiquiti UISP server and, if you allow it, restart a device or
power-cycle a PoE port. Written from UISP's published API description. No code was taken from other projects.

**Status:** the read-only tools have been checked against a real UISP 3.1 server. Restart and PoE cycle have only
been tested against a simulated UISP, so try them on something unimportant first.

## Tools

| Tool | What it does |
|---|---|
| `uisp_status` | Connection check, version, device counts |
| `uisp_list_devices`, `uisp_get_device` | Find a device by name, IP or MAC; see its health |
| `uisp_list_ports` | Link, speed, PoE and errors for each port |
| `uisp_find_mac` | Which switch port a MAC address is on |
| `uisp_list_sites`, `uisp_list_outages`, `uisp_list_logs` | Sites, outages, event log |
| `uisp_restart_device`, `uisp_cycle_poe` | Only when `ENABLE_WRITES=true` |

## Set up

You need a machine with Docker that can reach UISP, and an HTTPS address that Anthropic's cloud can reach
(a reverse proxy or tunnel). If you already publish another MCP connector, the same route will probably work here.

On a Raspberry Pi the operating system must be 64-bit for Docker: `dpkg --print-architecture` should print `arm64`.
The image does not build on a 32-bit system; use "Without Docker" below instead.

1. In UISP, create an API token under your user's settings. Use a **read-only** token to begin with.
2. In this folder:

   ```sh
   cp .env.example .env                       # then set UISP_URL and CONNECTOR_ALLOWED_HOSTS
   mkdir -p secrets
   printf %s 'PASTE-UISP-TOKEN' > secrets/uisp_token
   openssl rand -hex 32 > secrets/connector_token
   chmod 700 secrets && chmod 644 secrets/*   # the container runs as an unprivileged user
   docker compose up -d --build
   curl http://127.0.0.1:8080/healthz         # {"status":"ok"}
   ```

3. Point your HTTPS proxy at `127.0.0.1:8080`, passing the original Host header through.
4. In claude.ai, add a custom connector with the URL `https://YOUR-HOST/mcp`. Under **Request headers** add
   `authorization` with the value `Bearer ` followed by the contents of `secrets/connector_token`.

Request headers are in beta and not on every account. If you don't see the section, have your proxy do the sign-in
(OAuth) and add the `authorization` header itself. Do not remove the token check.

**Self-signed or private UISP certificate:** save the certificate, or the certificate of the authority that signed
it, as a file. Mount it into the container and set `UISP_CA_FILE` to its path. The host name in `UISP_URL` must match
the certificate. There is no option to turn checks off; if the certificate is refused, the error says why.

**Without Docker** (works on 32-bit Raspberry Pi OS; needs `gcc` and `libffi-dev`, and [uv](https://docs.astral.sh/uv/)):

```sh
sudo useradd --system --home-dir /opt/uisp-mcp --create-home --shell /usr/sbin/nologin uispmcp
sudo -u uispmcp -H git clone https://github.com/BWilky/uisp-connector.git /opt/uisp-mcp/app
sudo -u uispmcp -H uv venv --python 3.13 /opt/uisp-mcp/venv
sudo -u uispmcp -H env VIRTUAL_ENV=/opt/uisp-mcp/venv uv pip install --require-hashes -r /opt/uisp-mcp/app/requirements.lock
sudo cp /opt/uisp-mcp/app/deploy/uisp-connector.service /etc/systemd/system/
```

Put the settings from `.env.example` in `/etc/uisp-mcp/uisp.env`, plus `PYTHONPATH=/opt/uisp-mcp/app/src`,
`UISP_TOKEN_FILE=/etc/uisp-mcp/uisp_token` and `CONNECTOR_TOKEN_FILE=/etc/uisp-mcp/connector_token`. Create the two
token files as in step 2, owned by `root:uispmcp` with mode `640`. Then `sudo systemctl enable --now uisp-connector`.

**Local use, no web address needed:**
`claude mcp add uisp -e UISP_URL=... -e UISP_TOKEN_FILE=... -e PYTHONPATH=$PWD/src -- python -m uisp_connector --stdio`

## Turning on restart and PoE cycle

Set `ENABLE_WRITES=true`, switch to a UISP token that can write, and run `docker compose up -d`. Test on a port that
powers something unimportant.

Each action first returns a preview and a one-use code that expires in 5 minutes. The code only works for that exact
action. It is a guard against mistakes, not proof that a person agreed, so keep Claude's own approval prompt on for
these two tools.

PoE cycling writes the port's settings back with PoE off, waits, restores the original value and checks it. It refuses
ports with no PoE, PoE already off or passthrough, and the device's own uplink (see below). It reads the port again
just before each write, so it refuses a port that changed since the preview and keeps an edit made in UISP during the
cycle. If UISP rejects the change, for example because the token is read-only, it says so and changes nothing.

**Tell it where the uplinks are.** If a device's own uplink port lost power, UISP could no longer reach the device to
turn it back on. UISP often doesn't say which port that is, so the connector works it out and refuses to cycle PoE when
it can't be sure:

- `GATEWAY_MAC`: the MAC address of your main router on the network your devices are managed from. The port that leads
  to it is the uplink. This is enough for switches that report MAC addresses per port.
- `UPLINK_PORTS`: for devices that only report a bridge such as `switch0` (EdgeRouters do), list the uplink port by
  hand as `DEVICE_ID=PORT`, separated by commas. Update it if you move the cable: the connector only notices a move
  when the listed port has no link.

If the two disagree, it refuses.

A normal stop waits for a cycle in progress to put power back: `docker compose stop` and `up -d` allow 90 seconds, and
the local mode finishes the cycle before it exits on SIGTERM or Ctrl-C. **If the process is killed or the machine loses
power during the off period, the port stays off** until someone turns it on in UISP. Don't cycle a port that carries
the connector's own network path.

## Safety design

- Refuses to start without a connector token of 32+ characters, or if UISP isn't on https
- IDs and port names are checked and encoded, so they can't reach other UISP endpoints
- Returns chosen fields only. It never calls the credential, user or backup endpoints
- Never follows redirects; limits request and response sizes; never logs tokens
- Sends UISP at most 10 reads at a time across all calls, so a burst of lookups can't jam it
- Dependencies are pinned by hash

## Develop

`uv sync && uv run pytest`. To re-scan: `uv run bandit -r src` and `uv run pip-audit -r requirements.lock`.
