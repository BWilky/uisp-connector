"""uisp-connector            serve over HTTP (for claude.ai)
uisp-connector --stdio    run as a local process (for Claude Code / Desktop)"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import sys
from collections.abc import Awaitable, Callable
from typing import Any

import uvicorn

from .client import UispClient
from .config import ConfigError, load_config
from .server import build_app, build_server
from .service import Service


def run_stdio(
    serve: Callable[[], Awaitable[None]],
    wait_for_writes: Callable[[], Awaitable[None]],
    exit_now: Callable[[int], Any] = os._exit,
) -> None:
    """Serve until the client goes away, or until SIGTERM or Ctrl-C.

    On a stop signal the server takes no new work, but a restart or PoE cycle already under way is
    left to finish, so power is back on before the process exits. Left alone, SIGTERM would kill the
    process mid-cycle and the port would stay off.
    """

    async def main() -> None:
        stop = asyncio.Event()
        with contextlib.suppress(NotImplementedError):  # Windows has no signal handlers on the loop
            for sig in (signal.SIGTERM, signal.SIGINT):
                asyncio.get_running_loop().add_signal_handler(sig, stop.set)
        server, stopping = asyncio.ensure_future(serve()), asyncio.ensure_future(stop.wait())
        await asyncio.wait({server, stopping}, return_when=asyncio.FIRST_COMPLETED)
        if server.done():
            stopping.cancel()
            return server.result()
        server.cancel()
        await asyncio.sleep(0)  # let the cancellation reach calls that have not started writing
        await wait_for_writes()
        # The server's stdin reader is a blocked thread that cannot be interrupted, so a normal
        # shutdown would hang until the client closes the pipe. Nothing is left to finish: leave now.
        exit_now(0)

    asyncio.run(main())


def main() -> None:
    stdio = sys.argv[1:] == ["--stdio"]
    if sys.argv[1:] and not stdio:
        sys.exit(__doc__)
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    try:
        config = load_config(http=not stdio)
    except ConfigError as exc:
        sys.exit(f"Not starting: {exc}")
    client = UispClient(config)
    if stdio:
        service = Service(client, config.gateway_mac, config.uplink_ports)
        run_stdio(build_server(config, client, service).run_stdio_async, service.wait_for_writes)
    else:
        # One process only: confirmation codes live in memory.
        uvicorn.run(build_app(config, client), host=config.host, port=config.port, access_log=False, server_header=False)


if __name__ == "__main__":
    main()
