"""Automated parity & integrity tests for docs/ zero-install browser playground."""

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = ROOT / "docs"
CHECKER_JS = DOCS_DIR / "checker.js"
INDEX_HTML = DOCS_DIR / "index.html"


def _run_node_json(js_code: str):
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node binary not available on PATH")
    res = subprocess.run([node, "-e", js_code], cwd=str(ROOT), capture_output=True, text=True, check=True)
    return json.loads(res.stdout)


class TestBrowserDemoParity(unittest.TestCase):
    def test_files_exist_and_html_is_self_contained(self):
        self.assertTrue(CHECKER_JS.is_file())
        self.assertTrue(INDEX_HTML.is_file())
        html_text = INDEX_HTML.read_text(encoding="utf-8")
        # Zero external CDN script/stylesheet dependencies (privacy + offline guarantee)
        self.assertNotRegex(html_text, r'<script[^>]+src=["\']https?://')
        self.assertNotRegex(html_text, r'<link[^>]+href=["\']https?://')
        # References local checker.js and official Gumroad links
        self.assertIn('<script src="checker.js"></script>', html_text)
        self.assertIn("https://dagenuity.gumroad.com/l/jpmdx", html_text)
        self.assertIn("https://dagenuity.gumroad.com/l/rzjkeu", html_text)

        # Validate inline JS syntax using node --check if available
        node = shutil.which("node")
        if node:
            scripts = re.findall(r"<script>(.*?)</script>", html_text, re.S)
            self.assertTrue(scripts)
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
                tf.write("\n".join(scripts))
                tmp_js = Path(tf.name)
            try:
                chk1 = subprocess.run([node, "--check", str(CHECKER_JS)], capture_output=True, text=True)
                self.assertEqual(chk1.returncode, 0, msg=chk1.stderr)
                chk2 = subprocess.run([node, "--check", str(tmp_js)], capture_output=True, text=True)
                self.assertEqual(chk2.returncode, 0, msg=chk2.stderr)
            finally:
                tmp_js.unlink(missing_ok=True)

    def test_placeholder_secret_masking_and_relative_args(self):
        cfg = json.dumps(
            {
                "mcpServers": {
                    "broken": {
                        "command": "npx",
                        "args": ["-y", "./relative/server.py"],
                        "env": {"API_KEY": "YOUR_API_KEY", "SECRET": "super-secret-value-123"},
                        "headers": {"Authorization": "Bearer xxx", "X-Real": "real-header-secret-999"},
                    }
                }
            }
        )
        out = _run_node_json(
            f"""
            const m = require("./docs/checker.js");
            const r = m.checkConfigText({json.dumps(cfg)}, {{ client: "cursor", redact: true }});
            console.log(JSON.stringify({{ report: r, text: m.renderTextReport(r) }}));
            """
        )
        r = out["report"]
        txt = out["text"]
        self.assertEqual(r["exitCode"], 1)
        self.assertGreaterEqual(r["counts"]["FAIL"], 2)
        self.assertNotIn("super-secret-value-123", txt)
        self.assertNotIn("real-header-secret-999", txt)
        self.assertIn("GUI apps", txt)
        self.assertIn("./relative/server.py", txt)

    def test_v040_zero_false_positives_and_valid_comma_in_string(self):
        cfg = json.dumps(
            {
                "mcpServers": {
                    "fs": {
                        "command": "/opt/homebrew/bin/npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/alice/work"],
                        "env": {"NOTE": "string with ,} inside"},
                    },
                    "fetch": {
                        "command": "/Users/alice/.local/bin/uvx",
                        "args": ["owner/repo", "--url", "https://example.com/api"],
                    },
                }
            }
        )
        out = _run_node_json(
            f"""
            const m = require("./docs/checker.js");
            const r = m.checkConfigText({json.dumps(cfg)}, {{ client: "cursor", redact: true }});
            console.log(JSON.stringify({{ report: r, text: m.renderTextReport(r) }}));
            """
        )
        r = out["report"]
        txt = out["text"]
        self.assertEqual(r["exitCode"], 0)
        self.assertEqual(r["counts"]["FAIL"], 0)
        self.assertEqual(r["counts"]["WARN"], 0)
        self.assertNotIn("/Users/alice", txt)
        self.assertIn("~/work", txt)

    def test_trailing_comma_and_fix_preview(self):
        broken_json = '{\n  "mcpServers": {\n    "a": {\n      "command": "npx",\n      "args": ["-y", "@scope/pkg"],\n    },\n  }\n}'
        out = _run_node_json(
            f"""
            const m = require("./docs/checker.js");
            const r = m.checkConfigText({json.dumps(broken_json)}, {{ client: "cursor" }});
            console.log(JSON.stringify(r));
            """
        )
        self.assertEqual(out["exitCode"], 1)
        msgs = "\n".join(f["message"] for f in out["findings"])
        self.assertIn("trailing comma", msgs)
        self.assertTrue(out["fixPreview"]["fixable"])
        fixed_parsed = json.loads(out["fixPreview"]["fixedJson"])
        self.assertEqual(fixed_parsed["mcpServers"]["a"]["command"], "/opt/homebrew/bin/npx")

    def test_vscode_servers_root_key_and_tool_name_limits(self):
        vs_cfg = json.dumps({"servers": {"long_server_name_for_testing_limits_1234567890": {"url": "https://example.com/mcp"}}})
        tool_map = {
            "long_server_name_for_testing_limits_1234567890": [
                "short_tool_name_hitting_cursor_and_claude_limits_xx",
                "bad.tool.name",
                "dup_tool",
                "dup_tool",
                "a" * 129,
            ]
        }
        out = _run_node_json(
            f"""
            const m = require("./docs/checker.js");
            const r = m.checkConfigText({json.dumps(vs_cfg)}, {{ client: "vscode", toolMap: {json.dumps(tool_map)} }});
            console.log(JSON.stringify(r));
            """
        )
        msgs = "\n".join(f["message"] for f in out["findings"])
        self.assertIn("JSON valid and servers present", msgs)
        self.assertIn("Cursor tool name length warning", msgs)
        self.assertIn("Claude tool name length warning", msgs)
        self.assertIn("invalid characters", msgs)
        self.assertIn("duplicate tool name", msgs)
        self.assertIn("exceeds 128 characters", msgs)
        self.assertEqual(out["budgetPreview"]["totalServers"], 1)
        self.assertGreater(out["budgetPreview"]["totalTokens"], 0)


if __name__ == "__main__":
    unittest.main()
