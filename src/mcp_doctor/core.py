"""mcp-doctor core checks. Stdlib only."""
import json, os, re, shutil, ssl, subprocess, sys, urllib.request, urllib.error
from dataclasses import dataclass, field, asdict
from pathlib import Path

PASS, WARN, FAIL = "PASS", "WARN", "FAIL"
PLACEHOLDERS = {"", "xxx", "XXX", "your_api_key", "YOUR_API_KEY", "changeme", "CHANGE_ME", "todo", "TODO", "..."}
SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".py", ".ts", ".sh")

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
    if check == "env":
        return "Set a real value in the env block or your shell environment; never commit real secrets to the config file"
    if check == "http":
        return "Start the server, then verify the URL, port and TLS settings; test the endpoint with curl before launching the client"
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

def candidate_config_paths():
    h = Path.home()
    return [
        h / ".cursor" / "mcp.json",
        h / ".config" / "Claude" / "claude_desktop_config.json",
        h / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        h / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
        h / ".codeium" / "windsurf" / "mcp_config.json",
        h / ".windsurf" / "mcp_config.json",
    ]

def discover_configs():
    return [p for p in candidate_config_paths() if p.is_file()]

def probe_http(url, timeout=3):
    """Return (level, message). Lightweight HEAD/GET probe."""
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "mcp-doctor/0.1"})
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

def probe_stdio(command, args, env=None, timeout=5):
    """Start server, send initialize, inspect first stdout line. Returns (level, message)."""
    init = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                                  "clientInfo": {"name": "mcp-doctor", "version": "0.1"}}})
    full_env = dict(os.environ)
    if env:
        full_env.update({k: str(v) for k, v in env.items()})
    proc = None
    try:
        proc = subprocess.Popen([command] + list(args), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=full_env)
        try:
            out, _err = proc.communicate(input=init + "\n", timeout=timeout)
        except subprocess.TimeoutExpired:
            # Hard kill on timeout: kill() + wait() and close stdio pipes so
            # no zombie / orphaned hanging server is left behind.
            try:
                proc.kill()
            except Exception:
                pass
            try:
                out, _err = proc.communicate(timeout=5)
            except Exception:
                out = ""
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
            if proc.poll() is None:
                return FAIL, "probe timed out and process could not be confirmed exited"
            return FAIL, f"probe timed out after {timeout}s with no usable response (process killed and exited)"
        out = out or ""
    except Exception as e:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill(); proc.wait(timeout=5)
            except Exception:
                pass
        return FAIL, f"probe launch failed: {e.__class__.__name__}"
    lines = [ln for ln in out.splitlines() if ln.strip()]
    if not lines:
        return WARN, "probe got no stdout response"
    first = lines[0].strip()
    try:
        obj = json.loads(first)
    except Exception:
        return FAIL, "stdout pollution: first stdout line is not JSON (debug/print output on stdout)"
    if isinstance(obj, dict) and obj.get("jsonrpc") == "2.0" and "error" in obj:
        err = obj.get("error") if isinstance(obj.get("error"), dict) else {}
        code = err.get("code")
        return FAIL, f"stdio initialize rejected by server (JSON-RPC error{f' {code}' if code is not None else ''})"
    if isinstance(obj, dict) and obj.get("jsonrpc") == "2.0" and "result" in obj:
        return PASS, "stdio initialize handshake returned valid JSON-RPC"
    return WARN, "first stdout line is JSON but not a JSON-RPC response"

def check_config(path, probe=False, http_timeout=3, probe_timeout=5, http_probe_fn=probe_http):
    path = Path(path)
    report = Report(config=str(path))
    if not path.is_file():
        report.add(FAIL, "config", "-", "config file not found", "Check the --config path")
        return report
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        report.add(WARN, "json", "-", "UTF-8 BOM detected", "Save the file as UTF-8 without BOM")
    text = raw.decode("utf-8-sig", errors="replace")
    if re.search(r",\s*[}\]]", text):
        report.add(FAIL, "json", "-", "trailing comma detected in JSON", "Remove trailing commas")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        report.add(FAIL, "json", "-", f"invalid JSON at line {e.lineno} column {e.colno}: {e.msg}",
                   "Fix the JSON syntax")
        return report
    if not isinstance(data, dict) or "mcpServers" not in data:
        report.add(FAIL, "json", "-", "missing mcpServers root key", "Add a top-level \"mcpServers\" object")
        return report
    servers = data.get("mcpServers")
    if not isinstance(servers, dict) or not servers:
        report.add(WARN, "json", "-", "mcpServers is empty or not an object", "Define at least one server")
        return report
    report.add(PASS, "json", "-", "JSON valid and mcpServers present")
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            report.add(FAIL, "server", name, "server entry is not an object")
            continue
        url = cfg.get("url") or cfg.get("serverUrl")
        env = cfg.get("env") or {}
        # env checks (never include values)
        if isinstance(env, dict):
            for key, val in env.items():
                sval = "" if val is None else str(val)
                if sval == "":
                    report.add(WARN, "env", name, f"env {key} is empty (value masked: '')",
                               f"Set {key} in the environment or config")
                elif sval in PLACEHOLDERS or "YOUR_" in sval or sval.lower() in ("xxx", "your_api_key", "changeme"):
                    report.add(FAIL, "env", name, f"env {key} looks like a placeholder (value masked: ***)",
                               f"Replace the placeholder for {key} with a real value kept out of reports")
                else:
                    report.add(PASS, "env", name, f"env {key} is set (value masked: ***)")
        if url:
            level, msg = http_probe_fn(str(url), timeout=http_timeout)
            report.add(level, "http", name, f"endpoint probe {msg}",
                       "Check the server is running and the URL/port/TLS are correct" if level != PASS else "")
            continue
        command = cfg.get("command")
        args = cfg.get("args") or []
        if not command:
            report.add(FAIL, "command", name, "no command and no url/serverUrl", "Add a stdio command or an HTTP url")
            continue
        cmd_str = str(command)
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
            else:
                report.add(PASS, "command", name, f"command found on PATH: {cmd_str}")
        # args / script paths
        for a in args:
            sa = str(a)
            looks_path = ("/" in sa or "\\" in sa or sa.endswith(SCRIPT_EXTS))
            if not looks_path:
                continue
            p = Path(sa)
            if not p.is_absolute():
                report.add(WARN, "args", name, f"relative path argument risks failure in GUI apps (no fixed cwd): {sa}",
                           "Use an absolute path for local script arguments")
                # also check existence relative to config dir / cwd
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
            level, msg = probe_stdio(resolved, [str(a) for a in args], env=env if isinstance(env, dict) else None,
                                     timeout=probe_timeout)
            _sug = ""
            if level == FAIL and "timed out" in msg:
                _sug = "Check the server starts quickly and answers initialize; remove blocking startup work and log progress to stderr"
            elif level == FAIL:
                _sug = "Send logs to stderr, never print/log to stdout"
            report.add(level, "probe", name, msg, _sug)
    return report

def render_text(report, redact=False):
    lines = [f"Config: {report.config}"]
    for f in report.findings:
        line = f"[{f.level}] ({f.check}) {f.server}: {f.message}"
        if f.suggestion:
            line += f" | fix: {f.suggestion}"
        hint = getattr(f, "hint", "") or (f.suggestion if f.level in (WARN, FAIL) else "")
        if hint and hint != f.suggestion:
            line += f" | hint: {hint}"
        elif hint:
            line += f" | hint: {hint}"
        lines.append(line)
    c = report.counts()
    lines.append(f"Summary: PASS={c[PASS]} WARN={c[WARN]} FAIL={c[FAIL]} exit={report.exit_code}")
    out = "\n".join(lines)
    return redact_text(out, redact=redact)

def report_to_dict(report, redact=False):
    d = {"config": redact_text(report.config, redact=redact), "counts": report.counts(),
         "exit_code": report.exit_code,
         "findings": [{**asdict(f), "message": redact_text(f.message, redact=redact),
                       "suggestion": redact_text(f.suggestion, redact=redact),
                       "hint": redact_text(getattr(f, "hint", ""), redact=redact)} for f in report.findings]}
    return d
