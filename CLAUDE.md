# For Claude Code

Goal: deploy this connector on this machine following README.md, starting read-only.

- Never print, log or commit anything in `secrets/` or `.env`. Ask the user to paste tokens into the files themselves.
- Keep `ENABLE_WRITES=false` until the user has seen the read tools work and asks for writes.
- Never bypass certificate checks or the connector token to get past an error.
- This has only been run against a simulated UISP. On first contact with the real server, compare the output of
  `uisp_list_devices`, `uisp_list_ports` and `uisp_find_mac` with the UISP web page and fix field names in `service.py`.
- Before trusting `uisp_cycle_poe`, test it on an unimportant port: UISP may reject the full port object sent back by PUT.
- Run `uv run pytest` after any change.
