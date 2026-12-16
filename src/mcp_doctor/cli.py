import argparse, json, sys
from pathlib import Path
from . import __version__
from .core import check_config, discover_configs, render_text, report_to_dict

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="mcp-doctor",
        description="Diagnose MCP client configs (Cursor / Claude Desktop / Claude Code / Windsurf / VS Code / Antigravity).",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("--config", help="Path to a specific MCP config JSON")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--redact", action="store_true", help="Hide home directory paths in output")
    ap.add_argument("--probe", action="store_true", help="Run stdio initialize handshake + tools/list probe (5s timeout)")
    ap.add_argument("--timeout", type=float, default=3, help="HTTP probe timeout seconds (default 3)")
    ap.add_argument("--probe-timeout", type=float, default=5, help="Stdio probe timeout seconds (default 5)")
    ap.add_argument("--verbose", action="store_true", help="Also print each config file's mtime and short (12-char) sha256")
    ns = ap.parse_args(argv)
    paths = [Path(ns.config)] if ns.config else discover_configs()
    if not paths:
        msg = "No MCP config found in known locations; pass --config"
        if ns.json:
            print(json.dumps({"error": msg, "exit_code": 1}, indent=2))
        else:
            print(f"[FAIL] (config) -: {msg}")
        return 1
    reports = [check_config(p, probe=ns.probe, http_timeout=ns.timeout, probe_timeout=ns.probe_timeout) for p in paths]
    exit_code = 1 if any(r.exit_code for r in reports) else 0
    if ns.json:
        data = [report_to_dict(r, redact=ns.redact, verbose=ns.verbose) for r in reports]
        print(json.dumps(data[0] if len(data) == 1 else data, indent=2, ensure_ascii=False))
    else:
        for r in reports:
            print(render_text(r, redact=ns.redact, verbose=ns.verbose))
    return exit_code

if __name__ == "__main__":
    sys.exit(main())
