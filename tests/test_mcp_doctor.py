import json, os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from mcp_doctor.core import check_config, probe_stdio, probe_stdio_detailed, validate_tool_names, probe_http, render_text, report_to_dict, FAIL, WARN, PASS
from mcp_doctor.cli import main

def write(tmp, name, content, binary=False):
    p = Path(tmp) / name
    if binary:
        p.write_bytes(content)
    else:
        p.write_text(content, encoding="utf-8")
    return p

def levels(report, check=None):
    return [f.level for f in report.findings if check is None or f.check == check]

GOOD_SERVER = '''import sys, json
line = sys.stdin.readline()
req = json.loads(line)
print(json.dumps({"jsonrpc":"2.0","id":req.get("id",1),"result":{"protocolVersion":"2024-11-05","capabilities":{}}}), flush=True)
'''
POLLUTED_SERVER = '''import sys, json
print("debug starting up", flush=True)
line = sys.stdin.readline()
req = json.loads(line)
print(json.dumps({"jsonrpc":"2.0","id":1,"result":{}}), flush=True)
'''
REJECTING_SERVER = '''import sys, json
line = sys.stdin.readline()
req = json.loads(line)
print(json.dumps({"jsonrpc":"2.0","id":req.get("id",1),"error":{"code":-32602,"message":"bad params"}}), flush=True)
'''
HANGING_SERVER = '''import os, sys, time
pidfile = sys.argv[1]
with open(pidfile, "w") as fh:
    fh.write(str(os.getpid()))
time.sleep(60)
'''

class TestMcpDoctor(unittest.TestCase):
    def test_valid_config_passes(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "ok.json", json.dumps({"mcpServers": {"s": {"command": sys.executable, "args": []}}}))
            r = check_config(p)
            self.assertEqual(r.exit_code, 0)
            self.assertIn(PASS, levels(r, "command"))
    def test_malformed_json_fails(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "bad.json", "{ not json")
            r = check_config(p)
            self.assertEqual(r.exit_code, 1); self.assertIn(FAIL, levels(r, "json"))
    def test_trailing_comma_detected(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "tc.json", '{"mcpServers": {"s": {"command": "x",},}}')
            r = check_config(p)
            self.assertIn(FAIL, levels(r, "json"))
    def test_bom_detected(self):
        with tempfile.TemporaryDirectory() as t:
            data = b"\xef\xbb\xbf" + json.dumps({"mcpServers": {"s": {"command": sys.executable}}}).encode()
            p = write(t, "bom.json", data, binary=True)
            r = check_config(p)
            self.assertIn(WARN, levels(r, "json"))
    def test_missing_mcpservers_fails(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "m.json", json.dumps({"servers": {}}))
            r = check_config(p)
            self.assertEqual(r.exit_code, 1); self.assertIn(FAIL, levels(r, "json"))
    def test_missing_command_fails(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "c.json", json.dumps({"mcpServers": {"s": {"command": "definitely-not-a-real-command-xyz"}}}))
            r = check_config(p)
            self.assertIn(FAIL, levels(r, "command")); self.assertEqual(r.exit_code, 1)
    def test_relative_path_warns(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "r.json", json.dumps({"mcpServers": {"s": {"command": sys.executable, "args": ["./rel/server.py"]}}}))
            r = check_config(p)
            self.assertIn(WARN, levels(r, "args"))
    def test_missing_absolute_script_fails(self):
        with tempfile.TemporaryDirectory() as t:
            missing = str(Path(t) / "nope.py")
            p = write(t, "a.json", json.dumps({"mcpServers": {"s": {"command": sys.executable, "args": [missing]}}}))
            r = check_config(p)
            self.assertIn(FAIL, levels(r, "args"))
    def test_placeholder_env_fails_and_secret_masked(self):
        secret = "sk-real-secret-value-12345"
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "e.json", json.dumps({"mcpServers": {"s": {"command": sys.executable,
                "env": {"API_KEY": "YOUR_API_KEY", "REAL": secret, "EMPTY": ""}}}}))
            r = check_config(p)
            self.assertIn(FAIL, levels(r, "env")); self.assertIn(WARN, levels(r, "env"))
            out = render_text(r) + json.dumps(report_to_dict(r))
            self.assertNotIn(secret, out); self.assertNotIn("YOUR_API_KEY", out)
    def test_http_refused_fails_via_fake_probe(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "h.json", json.dumps({"mcpServers": {"s": {"url": "http://127.0.0.1:9/x"}}}))
            r = check_config(p, http_probe_fn=lambda url, timeout=3: (FAIL, "connection failed: ConnectionRefusedError"))
            self.assertIn(FAIL, levels(r, "http"))
    def test_http_500_fails_real_probe_fn_shape(self):
        lvl, msg = probe_http("http://127.0.0.1:9/x", timeout=1)
        self.assertEqual(lvl, FAIL)
    def test_probe_polluted_stdout_fails(self):
        with tempfile.TemporaryDirectory() as t:
            s = write(t, "polluted.py", POLLUTED_SERVER)
            lvl, msg = probe_stdio(sys.executable, [str(s)])
            self.assertEqual(lvl, FAIL); self.assertIn("pollution", msg)
    def test_probe_good_server_passes(self):
        with tempfile.TemporaryDirectory() as t:
            s = write(t, "good.py", GOOD_SERVER)
            lvl, msg = probe_stdio(sys.executable, [str(s)])
            self.assertEqual(lvl, PASS)
    def test_probe_rejected_initialize_fails(self):
        with tempfile.TemporaryDirectory() as t:
            s = write(t, "rejecting.py", REJECTING_SERVER)
            lvl, msg = probe_stdio(sys.executable, [str(s)])
            self.assertEqual(lvl, FAIL); self.assertIn("rejected", msg); self.assertIn("-32602", msg)
    def test_probe_flag_in_check_config_pollution(self):
        with tempfile.TemporaryDirectory() as t:
            s = write(t, "polluted.py", POLLUTED_SERVER)
            p = write(t, "p.json", json.dumps({"mcpServers": {"s": {"command": sys.executable, "args": [str(s)]}}}))
            r = check_config(p, probe=True)
            self.assertIn(FAIL, levels(r, "probe"))
    def test_redact_hides_home(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "x.json", json.dumps({"mcpServers": {"s": {"command": sys.executable}}}))
            r = check_config(p)
            # Simulate a home-based config path in the report text
            r.config = str(Path.home() / "secret-dir" / "c.json")
            out = render_text(r, redact=True)
            self.assertNotIn(str(Path.home()), out); self.assertIn("~", out)
    def test_cli_json_and_exit_code(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "bad.json", json.dumps({"mcpServers": {"s": {"command": "definitely-not-a-real-command-xyz"}}}))
            import io, contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = main(["--config", str(p), "--json", "--redact"])
            self.assertEqual(code, 1)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["exit_code"], 1)
    def test_missing_config_file_fails(self):
        r = check_config("/nonexistent/path/c.json")
        self.assertEqual(r.exit_code, 1)
    def test_probe_hanging_server_times_out_fail_and_process_exited(self):
        with tempfile.TemporaryDirectory() as t:
            pidfile = Path(t) / "pid.txt"
            s = write(t, "hanging.py", HANGING_SERVER)
            lvl, msg = probe_stdio(sys.executable, [str(s), str(pidfile)], timeout=0.3)
            self.assertEqual(lvl, FAIL); self.assertIn("timed out", msg)
            pid = int(pidfile.read_text().strip())
            # Process must already be dead after probe_stdio returns.
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)
    def test_hints_present_for_warn_fail_in_text_and_json(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "h.json", json.dumps({"mcpServers": {"s": {
                "command": "definitely-not-a-real-command-xyz",
                "args": ["./rel/server.py"],
                "env": {"EMPTY": ""}}}}))
            r = check_config(p)
            bad = [f for f in r.findings if f.level in (WARN, FAIL)]
            self.assertTrue(bad)
            for f in bad:
                self.assertTrue(f.hint, f"missing hint for {f.check}: {f.message}")
            text = render_text(r)
            self.assertIn("hint:", text)
            self.assertIn("which", text)  # command-not-found hint mentions which
            data = report_to_dict(r)
            for f in data["findings"]:
                if f["level"] in (WARN, FAIL):
                    self.assertTrue(f["hint"])
    def test_json_output_never_contains_real_secret(self):
        secret = "sk-live-REAL-secret-98765-do-not-print"
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "s.json", json.dumps({"mcpServers": {"s": {"command": sys.executable,
                "env": {"API_KEY": secret}}}}))
            import io, contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = main(["--config", str(p), "--json", "--redact"])
            out = buf.getvalue()
            self.assertNotIn(secret, out)
            data = json.loads(out)
            self.assertIn("findings", data)

def make_tools_server(tools=None, not_implemented=False):
    tools_json = json.dumps(tools or [])
    return f'''import sys, json
TOOLS = json.loads({tools_json!r})
NOT_IMPL = {not_implemented!r}
for line in sys.stdin:
    try:
        req = json.loads(line)
    except Exception:
        continue
    method = req.get("method")
    if method == "initialize":
        print(json.dumps({{"jsonrpc":"2.0","id":req.get("id",1),"result":{{"protocolVersion":"2024-11-05","capabilities":{{}}}}}}), flush=True)
    elif method == "tools/list":
        if NOT_IMPL:
            print(json.dumps({{"jsonrpc":"2.0","id":req.get("id",2),"error":{{"code":-32601,"message":"Method not found"}}}}), flush=True)
        else:
            print(json.dumps({{"jsonrpc":"2.0","id":req.get("id",2),"result":{{"tools":[{{"name": n}} for n in TOOLS]}}}}), flush=True)
'''

class TestToolsListV02(unittest.TestCase):
    def _probe_config(self, t, server_name, tools=None, not_implemented=False):
        s = write(t, "tools_server.py", make_tools_server(tools, not_implemented))
        p = write(t, "cfg.json", json.dumps({"mcpServers": {server_name: {"command": sys.executable, "args": [str(s)]}}}))
        return check_config(p, probe=True)
    def test_validate_legal_tool_passes(self):
        out = validate_tool_names("srv", ["get_data", "search-2"])
        self.assertTrue(out); self.assertTrue(all(l == PASS for l, _, _ in out))
    def test_validate_illegal_characters_fail(self):
        for bad in ["my.tool", "a/b", "has space"]:
            out = validate_tool_names("srv", [bad])
            self.assertEqual(out[0][0], FAIL, bad); self.assertIn("invalid characters", out[0][1]); self.assertTrue(out[0][2])
    def test_validate_raw_over_128_fails(self):
        out = validate_tool_names("srv", ["a" * 129])
        self.assertEqual(out[0][0], FAIL); self.assertIn("exceeds 128", out[0][1])
    def test_validate_prefix_only_over_128_warns(self):
        # raw 120 <= 128, prefix mcp__myserver__ = 15, total 135 > 128
        out = validate_tool_names("myserver", ["a" * 120])
        self.assertEqual(out[0][0], WARN); self.assertIn("15", out[0][1]); self.assertIn("120", out[0][1]); self.assertIn("135", out[0][1]); self.assertIn("server key", out[0][2])
    def test_probe_tools_legal_passes_via_config(self):
        with tempfile.TemporaryDirectory() as t:
            r = self._probe_config(t, "srv", ["get_data"])
            self.assertIn(PASS, levels(r, "probe")); self.assertIn(PASS, levels(r, "tools")); self.assertEqual(r.exit_code, 0)
    def test_probe_tools_illegal_char_fails_via_config(self):
        with tempfile.TemporaryDirectory() as t:
            r = self._probe_config(t, "srv", ["bad.name"])
            self.assertIn(FAIL, levels(r, "tools")); self.assertEqual(r.exit_code, 1)
    def test_probe_tools_raw_over_128_fails_via_config(self):
        with tempfile.TemporaryDirectory() as t:
            r = self._probe_config(t, "srv", ["b" * 129])
            self.assertIn(FAIL, levels(r, "tools")); self.assertEqual(r.exit_code, 1)
    def test_probe_tools_prefix_only_over_128_warns_via_config(self):
        with tempfile.TemporaryDirectory() as t:
            r = self._probe_config(t, "myserver", ["c" * 120])
            self.assertIn(WARN, levels(r, "tools")); self.assertNotIn(FAIL, levels(r, "tools")); self.assertEqual(r.exit_code, 0)
    def test_probe_tools_list_not_implemented_degrades(self):
        with tempfile.TemporaryDirectory() as t:
            s = write(t, "ni.py", make_tools_server([], not_implemented=True))
            lvl, msg, tools = probe_stdio_detailed(sys.executable, [str(s)])
            self.assertEqual(lvl, PASS); self.assertIn("-32601", msg); self.assertIsNone(tools)
            r = self._probe_config(t, "srv", [], not_implemented=True)
            self.assertIn(PASS, levels(r, "probe")); self.assertEqual(r.exit_code, 0)
    def test_probe_tools_empty_list_degrades(self):
        with tempfile.TemporaryDirectory() as t:
            lvl, msg, tools = probe_stdio_detailed(sys.executable, [str(write(t, "e.py", make_tools_server([])))])
            self.assertEqual(lvl, PASS); self.assertEqual(tools, [])

class TestV030CommunityFeedback(unittest.TestCase):
    def test_p0_config_path_and_json_error_line_column(self):
        with tempfile.TemporaryDirectory() as t:
            # Error is on line 3 ("bad" token).
            p = write(t, "bad3.json", '{\n  "mcpServers": {\n    bad\n  }\n}\n')
            r = check_config(p)
            self.assertEqual(r.exit_code, 1)
            msgs = [f.message for f in r.findings if f.check == "json" and f.level == FAIL]
            self.assertTrue(msgs)
            self.assertIn("line=3", msgs[0]); self.assertIn("column=", msgs[0])
            self.assertIn("line 3 column", msgs[0])
            text = render_text(r)
            self.assertTrue(text.startswith(f"Config: {p}"))
            self.assertEqual(report_to_dict(r)["config"], str(p))
    def test_p1_cursor_warn_over_60_with_split_lengths(self):
        out = validate_tool_names("abcd", ["t" * 57])  # 4 + 57 = 61
        cursor = [m for l, m, h in out if l == WARN and "Cursor" in m]
        self.assertTrue(cursor)
        self.assertIn("server_prefix_len=4", cursor[0]); self.assertIn("tool_name_len=57", cursor[0]); self.assertIn("combined_len=61", cursor[0])
        self.assertIn("hash", cursor[0]); self.assertIn("settings UI will still warn", cursor[0])
        hint = [h for l, m, h in out if "Cursor" in m][0]
        self.assertIn("server key", hint)
        # 61 <= 64: no Claude combined-length warning yet
        self.assertFalse([m for l, m, h in out if "Claude tool name length warning" in m])
    def test_p1_claude_warn_over_64_with_split_lengths(self):
        out = validate_tool_names("abcd", ["t" * 61])  # 4 + 61 = 65
        claude = [m for l, m, h in out if l == WARN and "Claude tool name length warning" in m]
        self.assertTrue(claude)
        self.assertIn("server_prefix_len=4", claude[0]); self.assertIn("tool_name_len=61", claude[0]); self.assertIn("combined_len=65", claude[0])
    def test_p1_split_lengths_in_pass_message(self):
        out = validate_tool_names("srv", ["get_data"])
        self.assertIn("server_prefix_len=3", out[0][1]); self.assertIn("tool_name_len=8", out[0][1]); self.assertIn("combined_len=11", out[0][1])
    def test_p2_verbose_mtime_and_short_sha256_default_hidden(self):
        import hashlib
        with tempfile.TemporaryDirectory() as t:
            content = json.dumps({"mcpServers": {"s": {"command": sys.executable}}})
            p = write(t, "v.json", content)
            r = check_config(p)
            expected = hashlib.sha256(Path(p).read_bytes()).hexdigest()[:12]
            self.assertEqual(r.config_sha256_short, expected); self.assertEqual(len(r.config_sha256_short), 12)
            self.assertTrue(r.config_mtime)
            verbose_text = render_text(r, verbose=True)
            self.assertIn(expected, verbose_text); self.assertIn("Config mtime", verbose_text)
            self.assertNotIn("Config sha256", render_text(r))
            d = report_to_dict(r, verbose=True)
            self.assertEqual(d["config_sha256_short"], expected); self.assertEqual(d["config_mtime"], r.config_mtime)
            self.assertNotIn("config_sha256_short", report_to_dict(r))
    def test_p2_cli_verbose_flag(self):
        import io, contextlib, hashlib
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "cv.json", json.dumps({"mcpServers": {"s": {"command": sys.executable}}}))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = main(["--config", str(p), "--verbose", "--redact"])
            self.assertEqual(code, 0)
            out = buf.getvalue()
            self.assertIn(hashlib.sha256(Path(p).read_bytes()).hexdigest()[:12], out); self.assertIn("Config mtime", out)
    def test_p2_diff_fixture_one_server_difference(self):
        import hashlib
        with tempfile.TemporaryDirectory() as t:
            base = {"mcpServers": {"alpha": {"command": sys.executable}}}
            extra = {"mcpServers": {"alpha": {"command": sys.executable}, "beta": {"command": sys.executable}}}
            pa = write(t, "a.json", json.dumps(base)); pb = write(t, "b.json", json.dumps(extra))
            ra, rb = check_config(pa), check_config(pb)
            # Paths and hashes accurately distinguish the two fixtures.
            self.assertEqual(ra.config, str(pa)); self.assertEqual(rb.config, str(pb))
            self.assertNotEqual(ra.config_sha256_short, rb.config_sha256_short)
            self.assertEqual(rb.config_sha256_short, hashlib.sha256(Path(pb).read_bytes()).hexdigest()[:12])
            # Diagnosis difference: only B reports findings for server "beta".
            self.assertFalse([f for f in ra.findings if f.server == "beta"])
            self.assertTrue([f for f in rb.findings if f.server == "beta"])
            self.assertEqual([f for f in ra.findings if f.server == "alpha"], [f for f in rb.findings if f.server == "alpha"])


class TestV040FixesAndHardening(unittest.TestCase):
    def test_npm_scoped_package_and_urls_do_not_false_positive_as_relative_path(self):
        with tempfile.TemporaryDirectory() as t:
            cfg = {
                "mcpServers": {
                    "fs": {
                        "command": sys.executable,
                        "args": ["-y", "@modelcontextprotocol/server-filesystem", "https://example.com/mcp", "--flag=foo/bar"],
                    }
                }
            }
            p = write(t, "ok_npm.json", json.dumps(cfg))
            r = check_config(p)
            self.assertEqual(r.exit_code, 0)
            self.assertEqual(levels(r, "args"), [], msg=f"Unexpected args findings: {r.findings}")

    def test_gui_path_risk_warns_for_shell_only_resolved_command(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "gui.json", json.dumps({"mcpServers": {"s": {"command": "uvx", "args": ["mcp-server-git"]}}}))
            with mock.patch("mcp_doctor.core.shutil.which", return_value="/Users/dev/.local/bin/uvx"):
                r = check_config(p)
            self.assertEqual(r.exit_code, 0)
            cmd_findings = [f for f in r.findings if f.check == "command"]
            self.assertTrue(cmd_findings)
            if os.name != "nt":
                self.assertEqual(cmd_findings[0].level, WARN)
                self.assertIn("/Users/dev/.local/bin/uvx", cmd_findings[0].hint)

    def test_probe_skips_server_notifications_and_detects_duplicate_tools(self):
        notify_and_dup_server = '''import sys, json
for line in sys.stdin:
    req = json.loads(line)
    m = req.get("method")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","method":"notifications/message","params":{"data":"booting"}}), flush=True)
        print(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"protocolVersion":"2024-11-05","capabilities":{}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","method":"notifications/tools/list_changed"}), flush=True)
        print(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"tools":[{"name":"search"},{"name":"search"}]}}), flush=True)
'''
        with tempfile.TemporaryDirectory() as t:
            s = write(t, "notif_srv.py", notify_and_dup_server)
            p = write(t, "cfg.json", json.dumps({"mcpServers": {"srv": {"command": sys.executable, "args": [str(s)]}}}))
            r = check_config(p, probe=True)
            self.assertIn(PASS, levels(r, "probe"))
            tool_fails = [f for f in r.findings if f.check == "tools" and f.level == FAIL]
            self.assertTrue(tool_fails)
            self.assertIn("duplicate tool name", tool_fails[0].message)
            self.assertEqual(r.exit_code, 1)

    def test_http_headers_placeholder_and_secret_masking_and_forwarding(self):
        secret = "Bearer sk-real-auth-token-99999"
        seen_headers = {}
        def fake_probe(url, timeout=3, headers=None):
            seen_headers.update(headers or {})
            return PASS, "HTTP 200"
        with tempfile.TemporaryDirectory() as t:
            cfg = {
                "mcpServers": {
                    "remote": {
                        "url": "https://mcp.example.com/sse",
                        "headers": {
                            "Authorization": secret,
                            "X-Bad": "Bearer YOUR_API_KEY",
                        },
                    }
                }
            }
            p = write(t, "hdr.json", json.dumps(cfg))
            r = check_config(p, http_probe_fn=fake_probe)
            self.assertEqual(seen_headers.get("Authorization"), secret)
            self.assertIn(FAIL, levels(r, "headers"))
            self.assertIn(PASS, levels(r, "headers"))
            out = render_text(r) + json.dumps(report_to_dict(r))
            self.assertNotIn("sk-real-auth-token-99999", out)
            self.assertNotIn("YOUR_API_KEY", out)

    def test_vscode_mcp_json_supports_servers_root_key(self):
        with tempfile.TemporaryDirectory() as t:
            vdir = Path(t) / ".vscode"
            vdir.mkdir()
            p = vdir / "mcp.json"
            p.write_text(json.dumps({"servers": {"local": {"command": sys.executable, "args": []}}}), encoding="utf-8")
            r = check_config(p)
            self.assertEqual(r.exit_code, 0)
            self.assertIn(PASS, levels(r, "json"))

    def test_valid_json_with_comma_bracket_inside_string_does_not_false_fail(self):
        with tempfile.TemporaryDirectory() as t:
            cfg = {"mcpServers": {"s": {"command": sys.executable, "args": ["--expr", "a, ]"]}}}
            p = write(t, "str_comma.json", json.dumps(cfg))
            r = check_config(p)
            self.assertEqual(r.exit_code, 0)
            self.assertNotIn(FAIL, levels(r, "json"))

    def test_render_text_does_not_duplicate_identical_fix_and_hint(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, "dup.json", json.dumps({"mcpServers": {"s": {"command": "definitely-not-a-real-command-xyz"}}}))
            r = check_config(p)
            text = render_text(r)
            self.assertIn("| hint:", text)
            self.assertNotIn("| fix:", text)

    def test_cli_version_flag(self):
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as cm:
                main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("0.4.0", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
