# mcp-doctor
[中文说明](README_ZH.md)

A zero-dependency Python CLI that diagnoses broken [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server configurations for **Cursor**, **Claude Desktop**, **Claude Code**, **Windsurf**, **VS Code**, and **Antigravity** in seconds.

![mcp-doctor demo](assets/demo.gif)

## Quick Start

**Fastest free try (zero install):** the browser checker at `https://liuzhi1108-bot.github.io/mcp-doctor/` runs 100% offline in your browser.

Or run the CLI locally — requires Python 3.9+ (stdlib only):

```bash
git clone https://github.com/liuzhi1108-bot/mcp-doctor.git
cd mcp-doctor
pip install -e .

# Auto-detect Cursor / Claude Desktop / Windsurf configs
mcp-doctor

# Check a specific config file
mcp-doctor --config examples/bad-config.json

# Run active stdio JSON-RPC initialize probe (5s timeout, catches stdout pollution)
mcp-doctor --config examples/bad-config.json --probe

# Machine-readable JSON output + hide home directory paths
mcp-doctor --json --redact
```
One line, clone to first diagnosis on the bundled sample config:

```bash
git clone https://github.com/liuzhi1108-bot/mcp-doctor.git && cd mcp-doctor && pip install -e . && mcp-doctor --config examples/bad-config.json
```

## Why?

Most MCP setup failures come down to the same handful of silent traps:
- GUI apps (`Cursor`, `Claude Desktop`) not inheriting your shell `$PATH` (`npx` / `uvx` not found)
- Relative script paths breaking because GUI apps have no predictable working directory
- Invalid JSON, trailing commas, or UTF-8 BOMs
- Placeholder API keys left in `env`
- `stdio` servers printing debug logs (`console.log` / `print`) to `stdout` and corrupting JSON-RPC framing

`mcp-doctor` catches all of them locally with zero third-party dependencies.

> Need auto-fix, multi-IDE sync and token budget audits? mcp-doctor Pro adds `--fix`, `--sync`, `--bundle` and `--budget` on top of everything here.
> See the [Pro listing](https://dagenuity.gumroad.com/l/jpmdx) for the Free vs Pro comparison (Pro tiers: $19 / $39).
>
> **Try in your browser (zero install, 100% offline):** open [`docs/index.html`](docs/index.html) locally or publish `/docs` on GitHub Pages (`https://liuzhi1108-bot.github.io/mcp-doctor/`).

## What's New in v0.4.0

- **Zero false positives on npm scoped packages & URLs** — `npx -y @modelcontextprotocol/server-filesystem`, `uvx owner/repo`, CLI flags, and `https://...` args are no longer falsely flagged as relative script paths.
- **Real GUI `$PATH` trap detection (macOS / Linux)** — when a bare command (`npx`, `uvx`, `node`, etc.) resolves to a user-shell-only path (NVM, Homebrew, `~/.local/bin`, pyenv, volta, conda), `mcp-doctor` now warns and prints the exact absolute path to paste into `"command"`.
- **Cross-platform `--probe` + notification-safe JSON-RPC + duplicate tool detection** — replaced POSIX-only `select()` with a cross-platform reader (now works on Windows too), safely skips server-initiated JSON-RPC notifications before `tools/list`, and fails on duplicate tool names that silently overwrite each other.
- **Authenticated HTTP/SSE headers + secret hygiene** — checks `headers` for placeholder credentials (`Bearer YOUR_API_KEY`), masks real tokens in both terminal and `--json` output, and sends configured headers during HTTP probes.
- **Broader client discovery & cleaner output** — auto-discovers project `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` (with `"servers"` root key support), `~/.claude.json`, and `~/.gemini/config/mcp_config.json`; fixes false trailing-comma errors on valid JSON strings; eliminates duplicated `fix:`/`hint:` text; adds `--version`.

## What's New in v0.3.0

- **Reports always print the config path actually read** — every report starts with the exact config file path, and JSON parse failures now report the precise line/column of the syntax error, so you can jump straight to the offending spot.
- **Tool-name length checks show the split** — the check now reports `server_prefix_len + tool_name_len = combined_len` separately instead of a single total. It warns when `combined_len` exceeds **60 for Cursor** or **64 for Claude** (shortening the server key is the workaround; hash-truncated names can still trip the client UI warning, and the report notes that). The existing 128-character checks are unchanged.
- **New `--verbose` flag** — shows each config file's modification time (mtime) and a 12-character short sha256, so you can confirm the file being read is the one you think it is.

## What It Checks

1. **Config Discovery & JSON Hygiene** — detects invalid JSON, trailing commas, BOMs, and missing `mcpServers`.
2. **Command Resolution** — verifies `stdio` binaries exist on `$PATH` and flags GUI `$PATH` traps with `which` fix hints.
3. **Path & Script Validation** — flags relative paths and missing local entry scripts.
4. **Env & Secret Hygiene** — flags empty values and placeholders (`YOUR_API_KEY`, `xxx`) while strictly masking real secret values in both terminal and `--json` output.
5. **HTTP / SSE Endpoint Probe** — lightweight connectivity check (3s default timeout) for `url` / `serverUrl` servers.
6. **Active `stdio` Handshake (`--probe`)** — sends a real MCP JSON-RPC `initialize` request, catches non-JSON `stdout` pollution, and cleanly terminates hung subprocesses on timeout.
7. **`tools/list` Discovery (`--probe`, v0.2.0)** — after a successful `initialize` handshake, sends `notifications/initialized` and a `tools/list` request over the same `stdio` process. A server that returns `-32601` (method not implemented) or an empty tool list is passed gracefully, not crashed on.
8. **Tool Name Silent-Drop Checks (`--probe`, v0.2.0)** — for every tool returned by `tools/list`: (a) charset — the name must match `^[a-zA-Z0-9_-]+$`, names containing dots/slashes/spaces are `FAIL`; (b) raw length — a name longer than 128 characters is `FAIL`; (c) client prefix budget — Claude Code exposes tools as `mcp__<server_name>__<tool_name>`, so if the raw name fits within 128 but the prefixed total exceeds 128, it is `WARN` (with the prefix + name = total breakdown), because Claude Code may silently drop that tool — shorten the server key in your config or the tool name.

## Example Output

```text
Config: examples/bad-config.json
[PASS] (json) -: JSON valid and mcpServers present
[FAIL] (env) broken-server: env API_KEY looks like a placeholder (value masked: ***)
[FAIL] (command) broken-server: command not found on PATH: definitely-not-a-real-command-xyz
  hint: GUI apps often miss it on PATH: run `which definitely-not-a-real-command-xyz` in a terminal and use the absolute path it prints, or install it first
[WARN] (args) broken-server: relative path argument risks failure in GUI apps: ./relative/server.py
[FAIL] (http) remote-server: endpoint probe connection failed: ConnectionRefusedError
Summary: PASS=1 WARN=3 FAIL=3 exit=1
```

## Need help fixing a complex MCP / AI app issue?

I take on fixed-scope debugging & deployment rescue for AI-built apps (Cursor / Lovable / Bolt / Replit) — failed deploys, Stripe/Auth bugs, stuck AI loops, and custom MCP work. Services and fixed prices are on my [CodeClinic card](https://github.com/liuzhi1108-bot/codeclinic-card).

Contact: dageniupia@gmail.com · [github.com/liuzhi1108-bot](https://github.com/liuzhi1108-bot)

## License

MIT
