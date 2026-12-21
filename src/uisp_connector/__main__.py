"""uisp-connector            serve over HTTP (for claude.ai)
uisp-connector --stdio    run as a local process (for Claude Code / Desktop)"""

from __future__ import annotations

import logging
import sys

import uvicorn

from .client import UispClient
from .config import ConfigError, load_config
from .server import build_app, build_server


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
        build_server(config, client).run("stdio")
    else:
        # One process only: confirmation codes live in memory.
        uvicorn.run(build_app(config, client), host=config.host, port=config.port, access_log=False, server_header=False)


if __name__ == "__main__":
    main()
