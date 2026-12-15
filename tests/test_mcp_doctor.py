import json, os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from mcp_doctor.core import check_config, probe_stdio, probe_http, render_text, report_to_dict, FAIL, WARN, PASS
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

if __name__ == "__main__":
    unittest.main()
