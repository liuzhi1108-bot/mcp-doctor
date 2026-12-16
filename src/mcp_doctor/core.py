"""mcp-doctor core checks. Stdlib only."""
import hashlib, inspect, json, os, queue, re, shutil, ssl, subprocess, sys, threading, time, urllib.request, urllib.error
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

from . import __version__

PASS, WARN, FAIL = "PASS", "WARN", "FAIL"
PLACEHOLDERS = {"", "xxx", "XXX", "your_api_key", "YOUR_API_KEY", "changeme", "CHANGE_ME", "todo", "TODO", "...", "<token>", "<api_key>"}
SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".py", ".ts", ".sh")
PKG_RUNNER_CMDS = {"npx", "npm", "pnpm", "yarn", "bunx", "uvx", "pipx"}
URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
MINIMAL_GUI_PATH_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")

def default_hint(check, message, suggestion=""):
    """Concrete, actionable hint for a WARN/FAIL finding."""
    if suggestion:
        return suggestion
    m = (message or "").lower()
    if "stdout pollution" in m or "not json" in m:
        return "Move all debug/log output to stderr (e.g. print(..., file=sys.stderr) or a stderr logger); stdout must carry JSON-RPC only"
    if "timed out" in m or "timeout" in m:
        return "Check the server starts quickly and answers the initialize request; remove blocking startup work and log progress to stderr"
    if check == "command" or "not found on path" in m:
        return "Run `which <command>` in a terminal and put the resulting absolute path in \"command\"; GUI apps often have a minimal PATH missing npx/uvx/node"
    if check == "args" or "relative path" in m:
        return "Replace the relative path with an absolute path (GUI apps have no fixed working directory)"
    if check in ("env", "headers"):
        return "Set a real value in the config or your shell environment; never commit real secrets to version control"
    if check == "tools" and "duplicate" in m:
        return "Ensure every tool returned by tools/list has a unique name; duplicate tool names cause clients to overwrite or silently drop tools"
    if check == "tools" and "prefix" in m:
        return "Shorten the server key in your client config (the \"mcpServers\" key) or shorten the tool name, so mcp__<server_name>__<tool_name> stays within 128 characters"
    if check == "tools" and ("character" in m or "invalid" in m):
        return "Rename the tool to use only letters, digits, underscores and hyphens (^[a-zA-Z0-9_-]+$); remove dots, slashes and spaces"
    if check == "tools":
        return "Shorten the tool name to 128 characters or fewer so clients do not silently drop it"
    if check == "http":
        return "Start the server, then verify the URL, headers, port and TLS settings; test the endpoint with curl before launching the client"
    if check == "json":
        return "Fix the JSON syntax (no trailing commas, UTF-8 without BOM) and keep a top-level \"mcpServers\" object"
    return "Fix the reported item and re-run mcp-doctor"

@dataclass
class Finding:
    level: str
    check: str
    server: str
    message: str
    suggestion: str = ""
    hint: str = ""

@dataclass
class Report:
    config: str
    findings: list = field(default_factory=list)
    config_mtime: str = ""
    config_sha256_short: str = ""
    def add(self, level, check, server, message, suggestion="", hint=""):
        if level in (WARN, FAIL) and not hint:
            hint = default_hint(check, message, suggestion)
        if level in (WARN, FAIL) and not suggestion:
            suggestion = hint
        self.findings.append(Finding(level, check, server, message, suggestion, hint))
    @property
    def exit_code(self):
        return 1 if any(f.level == FAIL for f in self.findings) else 0
    def counts(self):
        c = {PASS: 0, WARN: 0, FAIL: 0}
        for f in self.findings:
            c[f.level] = c.get(f.level, 0) + 1
        return c

def mask_secret(value):
    return "***" if value else ""

def redact_text(text, redact=False):
    if redact:
        home = str(Path.home())
        text = text.replace(home, "~")
    return text

def _looks_like_placeholder(value):
    sval = "" if value is None else str(value).strip()
    lower = sval.lower()
    if sval in PLACEHOLDERS or lower in PLACEHOLDERS:
        return True
    if "YOUR_" in sval or "REPLACE_ME" in sval.upper() or "INSERT_" in sval.upper():
        return True
    # Catch auth header placeholders like "Bearer YOUR_API_KEY" or "Bearer xxx"
    parts = sval.split()
    if len(parts) == 2 and parts[0].lower() in ("bearer", "token", "basic", "apikey"):
        tok = parts[1].strip()
        if tok in PLACEHOLDERS or tok.lower() in PLACEHOLDERS or "YOUR_" in tok or tok.startswith("<") and tok.endswith(">"):
            return True
    return False

def _is_vscode_mcp_path(path):
    p = Path(path)
    parts = [part.lower() for part in p.parts]
    if p.name.lower() != "mcp.json":
        return False
    if ".vscode" in parts:
        return True
    for i in range(len(parts) - 1):
        if parts[i] in ("code", "code - insiders") and parts[i + 1] == "user":
            return True
    return False

def _is_claude_code_user_json(path):
    return Path(path).name == ".claude.json"

def candidate_config_paths(cwd=None):
    h = Path.home()
    c = Path(cwd) if cwd is not None else Path.cwd()
    candidates = [
        # Project-scoped MCP configs (Claude Code, Cursor, VS Code)
        c / ".mcp.json",
        c / ".cursor" / "mcp.json",
        c / ".vscode" / "mcp.json",
        # User-global MCP configs
        h / ".cursor" / "mcp.json",
        h / ".claude.json",
        h / ".config" / "Claude" / "claude_desktop_config.json",
        h / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        h / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
        h / ".codeium" / "windsurf" / "mcp_config.json",
        h / ".windsurf" / "mcp_config.json",
        h / ".gemini" / "config" / "mcp_config.json",
        h / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
        h / ".config" / "Code" / "User" / "mcp.json",
        h / "AppData" / "Roaming" / "Code" / "User" / "mcp.json",
    ]
    deduped = []
    seen = set()
    for p in candidates:
        key = str(p.resolve()) if p.exists() else str(p)
        if key not in seen:
            seen.add(key)
            deduped.append(p)
    return deduped

def discover_configs(cwd=None):
    found = []
    for p in candidate_config_paths(cwd=cwd):
        if not p.is_file():
            continue
        # ~/.claude.json often exists without global mcpServers; skip empty/unrelated files during auto-discovery
        if _is_claude_code_user_json(p):
            try:
                raw = p.read_bytes()
                if not raw.strip():
                    continue
                parsed = json.loads(raw.decode("utf-8-sig", errors="replace"))
                if isinstance(parsed, dict) and not parsed.get("mcpServers"):
                    continue
            except Exception:
                pass
        # Skip 0-byte empty placeholder files during auto-discovery (e.g. untouched ~/.gemini/config/mcp_config.json)
        try:
            if p.stat().st_size == 0:
                continue
        except Exception:
            pass
        found.append(p)
    return found

def probe_http(url, timeout=3, headers=None):
    """Return (level, message). Lightweight GET probe supporting optional custom headers."""
    req_headers = {"User-Agent": f"mcp-doctor/{__version__}"}
    if isinstance(headers, dict):
        for k, v in headers.items():
            if k and v is not None and str(v) != "":
                req_headers[str(k)] = str(v)
    req = urllib.request.Request(url, method="GET", headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            if status >= 500:
                return FAIL, f"HTTP {status}"
            if status >= 400:
                return WARN, f"HTTP {status}"
            return PASS, f"HTTP {status}"
    except urllib.error.HTTPError as e:
        if e.code >= 500:
            return FAIL, f"HTTP {e.code}"
        return WARN, f"HTTP {e.code}"
    except ssl.SSLError as e:
        return FAIL, f"TLS error: {e.__class__.__name__}"
    except urllib.error.URLError as e:
        return FAIL, f"connection failed: {e.reason.__class__.__name__} (refused/unreachable/timeout)"
    except Exception as e:
        return FAIL, f"connection failed: {e.__class__.__name__}"

def _call_http_probe(http_probe_fn, url, timeout, headers=None):
    """Backward-compatible dispatcher for custom 2-arg test doubles and 3-arg probe_http."""
    try:
        sig = inspect.signature(http_probe_fn)
        if "headers" in sig.parameters or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
            return http_probe_fn(url, timeout=timeout, headers=headers)
    except Exception:
        pass
    return http_probe_fn(url, timeout=timeout)

TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
TOOL_NAME_MAX = 128
CURSOR_COMBINED_MAX = 60
CLAUDE_COMBINED_MAX = 64

def config_file_meta(path, raw):
    """Return (mtime_iso_utc, sha256_short_12) for a config file's raw bytes."""
    try:
        mtime = datetime.fromtimestamp(Path(path).stat().st_mtime, tz=timezone.utc).isoformat()
    except Exception:
        mtime = ""
    return mtime, hashlib.sha256(raw).hexdigest()[:12]

def validate_tool_names(server_name, tool_names):
    """Check tool names for silent-drop risks. Returns [(level, message, hint)].

    a) duplicate names: repeated tool names cause overwrite/silent drop -> FAIL
    b) charset: name must match ^[a-zA-Z0-9_-]+$ else FAIL
    c) raw length: len(name) > 128 else FAIL
    d) client prefix budget: Claude Code exposes tools as
       mcp__<server_name>__<tool_name>; if the raw name fits (<=128) but the
       prefixed total exceeds 128, WARN (client may silently drop the tool).
    """
    out = []
    seen = set()
    prefix = f"mcp__{server_name}__"
    server_prefix_len = len(str(server_name))
    for name in tool_names:
        sname = "" if name is None else str(name)
        if sname in seen:
            out.append((FAIL,
                        f"duplicate tool name {sname!r} returned by tools/list (clients may overwrite or silently drop duplicate tools)",
                        "Ensure every tool exposed by the server has a unique name"))
            continue
        seen.add(sname)
        if not TOOL_NAME_RE.match(sname):
            out.append((FAIL,
                        f"tool name {sname!r} contains invalid characters (must match ^[a-zA-Z0-9_-]+$; dots/slashes/spaces are not allowed)",
                        "Rename the tool to use only letters, digits, underscores and hyphens (^[a-zA-Z0-9_-]+$); remove dots, slashes and spaces"))
            continue
        if len(sname) > TOOL_NAME_MAX:
            out.append((FAIL,
                        f"tool name length {len(sname)} exceeds 128 characters (raw length > 128): {sname!r}",
                        "Shorten the tool name to 128 characters or fewer so clients do not silently drop it"))
            continue
        tool_name_len = len(sname)
        combined_len = server_prefix_len + tool_name_len
        split = f"server_prefix_len={server_prefix_len} + tool_name_len={tool_name_len} = combined_len={combined_len}"
        total = len(prefix) + len(sname)
        if total > TOOL_NAME_MAX:
            out.append((WARN,
                        f"tool name with Claude Code client prefix exceeds 128 characters: prefix length {len(prefix)} ({prefix!r}) + tool name length {len(sname)} = total {total} > 128; {split}; Claude Code may silently drop this tool",
                        "Shorten the server key in your client config (the \"mcpServers\" key) or shorten the tool name, so mcp__<server_name>__<tool_name> stays within 128 characters"))
        else:
            out.append((PASS, f"tool name OK: {sname} ({split}; prefixed length {total} <= 128)", ""))
        if combined_len > CURSOR_COMBINED_MAX:
            out.append((WARN,
                        f"Cursor tool name length warning: {split} > 60 (Cursor limit); shorten the server key in your local config to work around this; newer Cursor versions may apply hash truncation as a fallback, but the settings UI will still warn",
                        "Shorten the server key in your local config (the \"mcpServers\" key) or shorten the tool name so server_prefix_len + tool_name_len stays within 60 for Cursor; hash truncation in newer Cursor is only a fallback and the settings UI will still warn"))
        if combined_len > CLAUDE_COMBINED_MAX:
            out.append((WARN,
                        f"Claude tool name length warning: {split} > 64 (Claude limit); shorten the server key or the tool name",
                        "Shorten the server key in your client config (the \"mcpServers\" key) or shorten the tool name so server_prefix_len + tool_name_len stays within 64 for Claude"))
    return out

def _kill_and_wait(proc):
    """kill() + wait() and close pipes; True if process confirmed exited."""
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.wait(timeout=5)
    except Exception:
        pass
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        try:
            if stream and not stream.closed:
                stream.close()
        except Exception:
            pass
    return proc.poll() is not None

class _AsyncLineReader:
    """Cross-platform non-blocking stdout line reader (works on macOS, Linux, and Windows)."""
    def __init__(self, stream):
        self._q = queue.Queue()
        self._t = threading.Thread(target=self._pump, args=(stream,), daemon=True)
        self._t.start()

    def _pump(self, stream):
        try:
            while True:
                line = stream.readline()
                if not line:
                    self._q.put(("eof", ""))
                    return
                self._q.put(("ok", line.decode("utf-8", errors="replace")))
        except Exception:
            self._q.put(("eof", ""))

    def readline(self, timeout):
        if timeout <= 0:
            return "timeout", ""
        try:
            return self._q.get(timeout=timeout)
        except queue.Empty:
            return "timeout", ""

def _read_jsonrpc_for_id(reader, expected_id, timeout, allow_notifications=True):
    """Read lines until a JSON-RPC response matching expected_id arrives or timeout/eof.
    Returns (status, payload) where status is 'ok' | 'polluted' | 'not_rpc' | 'timeout' | 'eof'."""
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "timeout", None
        status, raw_line = reader.readline(remaining)
        if status != "ok":
            return status, None
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except Exception:
            return "polluted", stripped
        if not isinstance(obj, dict):
            return "not_rpc", obj
        # Skip valid server-initiated JSON-RPC notifications (no 'id', has 'method')
        if allow_notifications and obj.get("jsonrpc") == "2.0" and "method" in obj and "id" not in obj:
            continue
        if obj.get("id") == expected_id or "id" in obj or "result" in obj or "error" in obj:
            return "ok", obj
        return "not_rpc", obj

def probe_stdio_detailed(command, args, env=None, timeout=5, server_name="server"):
    """Initialize handshake, then notifications/initialized + tools/list on the
    SAME stdio process. Returns (level, message, tool_names_or_None).
    Cross-platform (macOS/Linux/Windows), skips valid JSON-RPC server notifications,
    and degrades gracefully when tools/list is unimplemented."""
    init = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                                  "clientInfo": {"name": "mcp-doctor", "version": __version__}}})
    full_env = dict(os.environ)
    if env:
        full_env.update({k: str(v) for k, v in env.items()})
    proc = None
    try:
        proc = subprocess.Popen([command] + list(args), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=full_env)
        reader = _AsyncLineReader(proc.stdout)
        try:
            proc.stdin.write((init + "\n").encode()); proc.stdin.flush()
        except Exception:
            pass
        status, obj = _read_jsonrpc_for_id(reader, expected_id=1, timeout=timeout, allow_notifications=True)
        if status == "timeout":
            exited = _kill_and_wait(proc)
            if not exited:
                return FAIL, "probe timed out and process could not be confirmed exited", None
            return FAIL, f"probe timed out after {timeout}s with no usable response (process killed and exited)", None
        if status == "eof":
            _kill_and_wait(proc)
            return WARN, "probe got no stdout response", None
        if status == "polluted":
            _kill_and_wait(proc)
            return FAIL, "stdout pollution: first stdout line is not JSON (debug/print output on stdout)", None
        if status == "not_rpc":
            _kill_and_wait(proc)
            return WARN, "first stdout line is JSON but not a JSON-RPC response", None
        if isinstance(obj, dict) and obj.get("jsonrpc") == "2.0" and "error" in obj:
            err = obj.get("error") if isinstance(obj.get("error"), dict) else {}
            code = err.get("code")
            _kill_and_wait(proc)
            return FAIL, f"stdio initialize rejected by server (JSON-RPC error{f' {code}' if code is not None else ''})", None
        if not (isinstance(obj, dict) and obj.get("jsonrpc") == "2.0" and "result" in obj):
            _kill_and_wait(proc)
            return WARN, "first stdout line is JSON but not a JSON-RPC response", None
        base = "stdio initialize handshake returned valid JSON-RPC"
        # Same process: initialized notification, then tools/list (id=2).
        try:
            notif = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
            req = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            proc.stdin.write((notif + "\n" + req + "\n").encode()); proc.stdin.flush()
        except Exception:
            _kill_and_wait(proc)
            return PASS, base + "; tools/list skipped (server closed stdin)", None
        status, tobj = _read_jsonrpc_for_id(reader, expected_id=2, timeout=timeout, allow_notifications=True)
        _kill_and_wait(proc)
        if status in ("timeout", "eof"):
            return PASS, base + "; tools/list unavailable (no response), skipped tool name checks", None
        if status == "polluted":
            return PASS, base + "; tools/list response was not JSON, skipped tool name checks", None
        if isinstance(tobj, dict) and "error" in tobj:
            err = tobj.get("error") if isinstance(tobj.get("error"), dict) else {}
            code = err.get("code")
            if code == -32601:
                return PASS, base + "; tools/list not implemented by server (-32601 Method not found), skipped tool name checks", None
            return PASS, base + f"; tools/list returned JSON-RPC error {code}, skipped tool name checks", None
        tools = []
        if isinstance(tobj, dict) and isinstance(tobj.get("result"), dict):
            raw_tools = tobj["result"].get("tools") or []
            if isinstance(raw_tools, list):
                for t in raw_tools:
                    if isinstance(t, dict) and "name" in t:
                        tools.append(str(t["name"]))
        if not tools:
            return PASS, base + "; tools/list returned an empty tool list, no tool name checks needed", []
        return PASS, base + f"; tools/list returned {len(tools)} tool(s)", tools
    except Exception as e:
        if proc is not None and proc.poll() is None:
            _kill_and_wait(proc)
        return FAIL, f"probe launch failed: {e.__class__.__name__}", None

def probe_stdio(command, args, env=None, timeout=5, server_name="server"):
    """Start server, send initialize (+tools/list), inspect responses. Returns (level, message)."""
    level, msg, _tools = probe_stdio_detailed(command, args, env=env, timeout=timeout, server_name=server_name)
    return level, msg

def _should_skip_arg_path_check(arg, cmd_base):
    """Avoid false positives on npm @scope/pkg, URLs, CLI flags, and package runner specifiers."""
    sa = arg.strip()
    if not sa or sa.startswith("-"):
        return True
    if URL_SCHEME_RE.match(sa):
        return True
    # npm scoped packages: @modelcontextprotocol/server-filesystem, @scope/pkg@1.2.3
    if sa.startswith("@") and "/" in sa:
        return True
    # Package runners (npx/uvx/pipx/bunx) commonly accept owner/repo or pkg@ver specifiers
    if cmd_base in PKG_RUNNER_CMDS:
        if not sa.startswith((".", "~", "/", "\\")) and not sa.endswith(SCRIPT_EXTS) and "\\" not in sa:
            return True
    return False

def _is_gui_path_risk(resolved_path):
    """Return True if a resolved executable lives outside minimal macOS/Linux GUI launchd PATH."""
    if os.name == "nt" or not resolved_path:
        return False
    parent = str(Path(resolved_path).parent)
    return parent not in MINIMAL_GUI_PATH_DIRS

def check_config(path, probe=False, http_timeout=3, probe_timeout=5, http_probe_fn=probe_http):
    path = Path(path)
    report = Report(config=str(path))
    if not path.is_file():
        report.add(FAIL, "config", "-", "config file not found", "Check the --config path")
        return report
    raw = path.read_bytes()
    report.config_mtime, report.config_sha256_short = config_file_meta(path, raw)
    if raw.startswith(b"\xef\xbb\xbf"):
        report.add(WARN, "json", "-", "UTF-8 BOM detected", "Save the file as UTF-8 without BOM")
    text = raw.decode("utf-8-sig", errors="replace")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        if re.search(r",\s*[}\]]", text):
            report.add(FAIL, "json", "-", "trailing comma detected in JSON", "Remove trailing commas")
        report.add(FAIL, "json", "-", f"invalid JSON at line {e.lineno} column {e.colno}: {e.msg}; line={e.lineno}, column={e.colno} in config file {path} (see the Config path printed in this report)",
                   f"Fix the JSON syntax at line {e.lineno}, column {e.colno} in the config file printed above")
        return report

    root_key = "mcpServers"
    if isinstance(data, dict) and "mcpServers" not in data and "servers" in data and _is_vscode_mcp_path(path):
        root_key = "servers"

    if not isinstance(data, dict) or root_key not in data:
        report.add(FAIL, "json", "-", "missing mcpServers root key", "Add a top-level \"mcpServers\" object")
        return report
    servers = data.get(root_key)
    if not isinstance(servers, dict) or not servers:
        report.add(WARN, "json", "-", f"{root_key} is empty or not an object", "Define at least one server")
        return report
    report.add(PASS, "json", "-", f"JSON valid and {root_key} present")
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            report.add(FAIL, "server", name, "server entry is not an object")
            continue
        url = cfg.get("url") or cfg.get("serverUrl")
        env = cfg.get("env") or {}
        headers = cfg.get("headers") or {}
        # env checks (never include values)
        if isinstance(env, dict):
            for key, val in env.items():
                sval = "" if val is None else str(val)
                if sval == "":
                    report.add(WARN, "env", name, f"env {key} is empty (value masked: '')",
                               f"Set {key} in the environment or config")
                elif _looks_like_placeholder(sval):
                    report.add(FAIL, "env", name, f"env {key} looks like a placeholder (value masked: ***)",
                               f"Replace the placeholder for {key} with a real value kept out of reports")
                else:
                    report.add(PASS, "env", name, f"env {key} is set (value masked: ***)")
        # headers checks (never include secret values)
        if isinstance(headers, dict):
            for key, val in headers.items():
                sval = "" if val is None else str(val)
                if sval == "":
                    report.add(WARN, "headers", name, f"header {key} is empty (value masked: '')",
                               f"Set a valid value for header {key} or remove it")
                elif _looks_like_placeholder(sval):
                    report.add(FAIL, "headers", name, f"header {key} looks like a placeholder (value masked: ***)",
                               f"Replace the placeholder in header {key} with a real credential kept out of reports")
                else:
                    report.add(PASS, "headers", name, f"header {key} is set (value masked: ***)")
        if url:
            level, msg = _call_http_probe(http_probe_fn, str(url), timeout=http_timeout, headers=headers if isinstance(headers, dict) else None)
            report.add(level, "http", name, f"endpoint probe {msg}",
                       "Check the server is running and the URL/headers/port/TLS are correct" if level != PASS else "")
            continue
        command = cfg.get("command")
        args = cfg.get("args") or []
        if not command:
            report.add(FAIL, "command", name, "no command and no url/serverUrl", "Add a stdio command or an HTTP url")
            continue
        cmd_str = str(command)
        cmd_base = Path(cmd_str).name.lower()
        if "/" in cmd_str or "\\" in cmd_str:
            p = Path(cmd_str)
            if not p.is_absolute():
                report.add(WARN, "command", name, f"command uses a relative path: {cmd_str}",
                           "Use an absolute path; GUI apps have no fixed working directory")
            elif not (p.is_file() and os.access(p, os.X_OK)):
                report.add(FAIL, "command", name, f"command not found or not executable: {cmd_str}",
                           "Install it or use an absolute executable path")
            else:
                report.add(PASS, "command", name, f"command executable found: {cmd_str}")
        else:
            found = shutil.which(cmd_str)
            if not found:
                report.add(FAIL, "command", name, f"command not found on PATH: {cmd_str}",
                           f"GUI apps often miss it on PATH: run `which {cmd_str}` in a terminal and use the absolute path it prints, or install it first")
            elif _is_gui_path_risk(found):
                report.add(WARN, "command", name,
                           f"command found on shell PATH at {found}, but GUI apps (Cursor/Claude Desktop) often do not inherit shell PATH directories (NVM/Homebrew/user-local)",
                           f"Replace \"command\": \"{cmd_str}\" with the absolute path \"{found}\" so GUI clients do not fail with ENOENT")
            else:
                report.add(PASS, "command", name, f"command found on PATH: {cmd_str}")
        # args / script paths
        for a in args:
            sa = str(a)
            if _should_skip_arg_path_check(sa, cmd_base):
                continue
            looks_path = ("/" in sa or "\\" in sa or sa.endswith(SCRIPT_EXTS))
            if not looks_path:
                continue
            p = Path(sa)
            if not p.is_absolute():
                report.add(WARN, "args", name, f"relative path argument risks failure in GUI apps (no fixed cwd): {sa}",
                           "Use an absolute path for local script arguments")
                if sa.endswith(SCRIPT_EXTS) and not (path.parent / sa).exists() and not Path(sa).exists():
                    report.add(WARN, "args", name, f"local script not found at relative path: {sa}",
                               "Check the script path")
            else:
                if sa.endswith(SCRIPT_EXTS) and not p.exists():
                    report.add(FAIL, "args", name, f"local script not found: {sa}", "Check the script path")
                elif p.exists():
                    report.add(PASS, "args", name, f"local script exists: {sa}")
        if probe:
            resolved = cmd_str if ("/" in cmd_str) else (shutil.which(cmd_str) or cmd_str)
            level, msg, tool_names = probe_stdio_detailed(resolved, [str(a) for a in args], env=env if isinstance(env, dict) else None,
                                     timeout=probe_timeout, server_name=name)
            _sug = ""
            if level == FAIL and "timed out" in msg:
                _sug = "Check the server starts quickly and answers initialize; remove blocking startup work and log progress to stderr"
            elif level == FAIL:
                _sug = "Send logs to stderr, never print/log to stdout"
            report.add(level, "probe", name, msg, _sug)
            if tool_names:
                for tlevel, tmsg, thint in validate_tool_names(name, tool_names):
                    report.add(tlevel, "tools", name, tmsg, thint)
    return report

def render_text(report, redact=False, verbose=False):
    lines = [f"Config: {report.config}"]
    if verbose:
        if getattr(report, "config_mtime", ""):
            lines.append(f"Config mtime (UTC): {report.config_mtime}")
        if getattr(report, "config_sha256_short", ""):
            lines.append(f"Config sha256 (short, 12): {report.config_sha256_short}")
    for f in report.findings:
        line = f"[{f.level}] ({f.check}) {f.server}: {f.message}"
        hint = getattr(f, "hint", "") or (f.suggestion if f.level in (WARN, FAIL) else "")
        if f.suggestion and hint and f.suggestion != hint:
            line += f" | fix: {f.suggestion} | hint: {hint}"
        elif hint:
            line += f" | hint: {hint}"
        elif f.suggestion:
            line += f" | fix: {f.suggestion}"
        lines.append(line)
    c = report.counts()
    lines.append(f"Summary: PASS={c[PASS]} WARN={c[WARN]} FAIL={c[FAIL]} exit={report.exit_code}")
    out = "\n".join(lines)
    return redact_text(out, redact=redact)

def report_to_dict(report, redact=False, verbose=False):
    d = {"config": redact_text(report.config, redact=redact), "counts": report.counts(),
         "exit_code": report.exit_code,
         "findings": [{**asdict(f), "message": redact_text(f.message, redact=redact),
                       "suggestion": redact_text(f.suggestion, redact=redact),
                       "hint": redact_text(getattr(f, "hint", ""), redact=redact)} for f in report.findings]}
    if verbose:
        d["config_mtime"] = getattr(report, "config_mtime", "")
        d["config_sha256_short"] = getattr(report, "config_sha256_short", "")
    return d
