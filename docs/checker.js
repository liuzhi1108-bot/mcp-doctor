/* mcp-doctor v0.4.0 browser diagnostic engine (100% client-side, zero dependencies).
 * Mirrors static rules from src/mcp_doctor/core.py for zero-install browser checks.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.McpDoctorWeb = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const VERSION = "0.4.0";
  const PASS = "PASS";
  const WARN = "WARN";
  const FAIL = "FAIL";

  const PLACEHOLDERS = new Set([
    "",
    "xxx",
    "XXX",
    "your_api_key",
    "YOUR_API_KEY",
    "changeme",
    "CHANGE_ME",
    "todo",
    "TODO",
    "...",
    "<token>",
    "<api_key>",
  ]);

  const SCRIPT_EXTS = [".js", ".mjs", ".cjs", ".py", ".ts", ".sh"];
  const PKG_RUNNER_CMDS = new Set(["npx", "npm", "pnpm", "yarn", "bunx", "uvx", "pipx"]);
  const GUI_PATH_SENSITIVE_CMDS = new Set([
    "npx",
    "npm",
    "pnpm",
    "yarn",
    "bunx",
    "uvx",
    "uv",
    "pipx",
    "node",
    "python",
    "python3",
    "deno",
    "docker",
  ]);
  const RECOMMENDED_PATHS = {
    npx: "/opt/homebrew/bin/npx",
    node: "/opt/homebrew/bin/node",
    npm: "/opt/homebrew/bin/npm",
    pnpm: "/opt/homebrew/bin/pnpm",
    uvx: "/Users/<you>/.local/bin/uvx",
    uv: "/Users/<you>/.local/bin/uv",
    python3: "/opt/homebrew/bin/python3",
    docker: "/usr/local/bin/docker",
  };
  const URL_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
  const TOOL_NAME_RE = /^[a-zA-Z0-9_-]+$/;
  const TOOL_NAME_MAX = 128;
  const CURSOR_COMBINED_MAX = 60;
  const CLAUDE_COMBINED_MAX = 64;

  function looksLikePlaceholder(value) {
    const sval = value === null || value === undefined ? "" : String(value).trim();
    const lower = sval.toLowerCase();
    if (PLACEHOLDERS.has(sval) || PLACEHOLDERS.has(lower)) return true;
    if (sval.includes("YOUR_") || sval.toUpperCase().includes("REPLACE_ME") || sval.toUpperCase().includes("INSERT_")) {
      return true;
    }
    const parts = sval.split(/\s+/);
    if (parts.length === 2 && ["bearer", "token", "basic", "apikey"].includes(parts[0].toLowerCase())) {
      const tok = parts[1].trim();
      if (
        PLACEHOLDERS.has(tok) ||
        PLACEHOLDERS.has(tok.toLowerCase()) ||
        tok.includes("YOUR_") ||
        (tok.startsWith("<") && tok.endsWith(">"))
      ) {
        return true;
      }
    }
    return false;
  }

  function endsWithScriptExt(s) {
    const lower = s.toLowerCase();
    return SCRIPT_EXTS.some((ext) => lower.endsWith(ext));
  }

  function shouldSkipArgPathCheck(arg, cmdBase) {
    const sa = String(arg || "").trim();
    if (!sa || sa.startsWith("-")) return true;
    if (URL_SCHEME_RE.test(sa)) return true;
    if (sa.startsWith("@") && sa.includes("/")) return true;
    if (PKG_RUNNER_CMDS.has(cmdBase)) {
      if (
        !sa.startsWith(".") &&
        !sa.startsWith("~") &&
        !sa.startsWith("/") &&
        !sa.startsWith("\\") &&
        !endsWithScriptExt(sa) &&
        !sa.includes("\\")
      ) {
        return true;
      }
    }
    return false;
  }

  function isAbsolutePath(s) {
    if (!s) return false;
    if (s.startsWith("/")) return true;
    if (/^[a-zA-Z]:[\\/]/.test(s)) return true;
    if (s.startsWith("\\\\")) return true;
    return false;
  }

  function baseName(cmdStr) {
    const cleaned = String(cmdStr || "").replace(/\\/g, "/");
    const idx = cleaned.lastIndexOf("/");
    return (idx >= 0 ? cleaned.slice(idx + 1) : cleaned).toLowerCase();
  }

  function redactPaths(text, redact) {
    if (!redact) return text;
    return String(text || "")
      .replace(/\/Users\/[^/\s"'`]+/g, "~")
      .replace(/\/home\/[^/\s"'`]+/g, "~")
      .replace(/[A-Za-z]:\\Users\\[^\\\s"'`]+/g, "~");
  }

  function defaultHint(check, message, suggestion) {
    if (suggestion) return suggestion;
    const m = String(message || "").toLowerCase();
    if (check === "command" || m.includes("path")) {
      return 'Run `which <command>` in a terminal and put the resulting absolute path in "command"; GUI apps often have a minimal PATH missing npx/uvx/node';
    }
    if (check === "args" || m.includes("relative path")) {
      return "Replace the relative path with an absolute path (GUI apps have no fixed working directory)";
    }
    if (check === "env" || check === "headers") {
      return "Set a real value in the config or your shell environment; never commit real secrets to version control";
    }
    if (check === "tools" && m.includes("duplicate")) {
      return "Ensure every tool returned by tools/list has a unique name; duplicate tool names cause clients to overwrite or silently drop tools";
    }
    if (check === "tools" && m.includes("prefix")) {
      return 'Shorten the server key in your client config (the "mcpServers" key) or shorten the tool name, so mcp__<server_name>__<tool_name> stays within 128 characters';
    }
    if (check === "tools" && (m.includes("character") || m.includes("invalid"))) {
      return "Rename the tool to use only letters, digits, underscores and hyphens (^[a-zA-Z0-9_-]+$); remove dots, slashes and spaces";
    }
    if (check === "tools") {
      return "Shorten the tool name to 128 characters or fewer so clients do not silently drop it";
    }
    if (check === "http") {
      return "Run `mcp-doctor --config <file>` locally to probe HTTP/SSE reachability and TLS settings";
    }
    if (check === "json") {
      return 'Fix the JSON syntax (no trailing commas, UTF-8 without BOM) and keep a top-level "mcpServers" object';
    }
    return "Fix the reported item and re-run mcp-doctor";
  }

  function computeJsonErrorLocation(text, err) {
    const msg = String((err && err.message) || "Invalid JSON");
    // Match V8/Node/Chrome "at line X column Y" or "at position N"
    const lcMatch = msg.match(/line\s+(\d+)\s+column\s+(\d+)/i);
    if (lcMatch) {
      return { line: Number(lcMatch[1]), column: Number(lcMatch[2]), msg };
    }
    const posMatch = msg.match(/position\s+(\d+)/i);
    if (posMatch) {
      const pos = Math.min(Number(posMatch[1]), text.length);
      const before = text.slice(0, pos);
      const lines = before.split(/\r?\n/);
      return {
        line: lines.length,
        column: lines[lines.length - 1].length + 1,
        msg,
      };
    }
    // Fallback: locate trailing comma if present
    const tcIdx = text.search(/,\s*[}\]]/);
    if (tcIdx >= 0) {
      const before = text.slice(0, tcIdx);
      const lines = before.split(/\r?\n/);
      return { line: lines.length, column: lines[lines.length - 1].length + 1, msg };
    }
    return { line: 1, column: 1, msg };
  }

  function validateToolNames(serverName, toolNames) {
    const out = [];
    const seen = new Set();
    const sName = String(serverName || "");
    const prefix = `mcp__${sName}__`;
    const serverPrefixLen = sName.length;

    for (const rawName of toolNames || []) {
      const sname = rawName === null || rawName === undefined ? "" : String(rawName).trim();
      if (!sname) continue;
      if (seen.has(sname)) {
        out.push({
          level: FAIL,
          check: "tools",
          server: sName,
          message: `duplicate tool name '${sname}' returned by tools/list (clients may overwrite or silently drop duplicate tools)`,
          hint: "Ensure every tool exposed by the server has a unique name",
        });
        continue;
      }
      seen.add(sname);

      if (!TOOL_NAME_RE.test(sname)) {
        out.push({
          level: FAIL,
          check: "tools",
          server: sName,
          message: `tool name '${sname}' contains invalid characters (must match ^[a-zA-Z0-9_-]+$; dots/slashes/spaces are not allowed)`,
          hint: "Rename the tool to use only letters, digits, underscores and hyphens (^[a-zA-Z0-9_-]+$); remove dots, slashes and spaces",
        });
        continue;
      }

      if (sname.length > TOOL_NAME_MAX) {
        out.push({
          level: FAIL,
          check: "tools",
          server: sName,
          message: `tool name length ${sname.length} exceeds 128 characters (raw length > 128): '${sname}'`,
          hint: "Shorten the tool name to 128 characters or fewer so clients do not silently drop it",
        });
        continue;
      }

      const toolNameLen = sname.length;
      const combinedLen = serverPrefixLen + toolNameLen;
      const split = `server_prefix_len=${serverPrefixLen} + tool_name_len=${toolNameLen} = combined_len=${combinedLen}`;
      const total = prefix.length + sname.length;

      if (total > TOOL_NAME_MAX) {
        out.push({
          level: WARN,
          check: "tools",
          server: sName,
          message: `tool name with Claude Code client prefix exceeds 128 characters: prefix length ${prefix.length} ('${prefix}') + tool name length ${sname.length} = total ${total} > 128; ${split}; Claude Code may silently drop this tool`,
          hint: 'Shorten the server key in your client config (the "mcpServers" key) or shorten the tool name, so mcp__<server_name>__<tool_name> stays within 128 characters',
        });
      } else {
        out.push({
          level: PASS,
          check: "tools",
          server: sName,
          message: `tool name OK: ${sname} (${split}; prefixed length ${total} <= 128)`,
          hint: "",
        });
      }

      if (combinedLen > CURSOR_COMBINED_MAX) {
        out.push({
          level: WARN,
          check: "tools",
          server: sName,
          message: `Cursor tool name length warning: ${split} > 60 (Cursor limit); shorten the server key in your local config to work around this; newer Cursor versions may apply hash truncation as a fallback, but the settings UI will still warn`,
          hint: 'Shorten the server key in your local config (the "mcpServers" key) or shorten the tool name so server_prefix_len + tool_name_len stays within 60 for Cursor; hash truncation in newer Cursor is only a fallback and the settings UI will still warn',
        });
      }

      if (combinedLen > CLAUDE_COMBINED_MAX) {
        out.push({
          level: WARN,
          check: "tools",
          server: sName,
          message: `Claude tool name length warning: ${split} > 64 (Claude limit); shorten the server key or the tool name`,
          hint: 'Shorten the server key in your client config (the "mcpServers" key) or shorten the tool name so server_prefix_len + tool_name_len stays within 64 for Claude',
        });
      }
    }
    return out;
  }

  function stripTrailingCommasOutsideStrings(text) {
    let out = "";
    let inString = false;
    let escaped = false;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (inString) {
        out += ch;
        if (escaped) {
          escaped = false;
        } else if (ch === "\\") {
          escaped = true;
        } else if (ch === '"') {
          inString = false;
        }
        continue;
      }
      if (ch === '"') {
        inString = true;
        out += ch;
        continue;
      }
      if (ch === ",") {
        let j = i + 1;
        while (j < text.length && /\s/.test(text[j])) j++;
        if (j < text.length && (text[j] === "}" || text[j] === "]")) {
          continue;
        }
      }
      out += ch;
    }
    return out;
  }

  function buildFixPreview(rawText, client) {
    let text = String(rawText || "");
    const changes = [];
    if (text.startsWith("\uFEFF")) {
      text = text.slice(1);
      changes.push("Removed UTF-8 BOM prefix");
    }
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch (_) {
      const stripped = stripTrailingCommasOutsideStrings(text);
      try {
        parsed = JSON.parse(stripped);
        changes.push("Removed trailing JSON comma(s)");
      } catch (_err) {
        return {
          fixable: false,
          changes: ["JSON has syntax errors beyond trailing commas; fix syntax first."],
          fixedJson: text,
        };
      }
    }

    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { fixable: false, changes: ["Top-level JSON must be an object."], fixedJson: text };
    }

    const rootKey =
      !("mcpServers" in parsed) && "servers" in parsed && client === "vscode"
        ? "servers"
        : "mcpServers";
    const servers = parsed[rootKey];
    if (servers && typeof servers === "object" && !Array.isArray(servers)) {
      for (const [name, cfg] of Object.entries(servers)) {
        if (!cfg || typeof cfg !== "object") continue;
        if (typeof cfg.command === "string" && !cfg.command.includes("/") && !cfg.command.includes("\\")) {
          const base = cfg.command.toLowerCase();
          if (RECOMMENDED_PATHS[base]) {
            const oldCmd = cfg.command;
            cfg.command = RECOMMENDED_PATHS[base];
            changes.push(`${name}: command "${oldCmd}" -> "${cfg.command}" (GUI-safe absolute path; Pro resolves via local PATH)`);
          }
        }
      }
    }

    if (!changes.length) {
      changes.push("No auto-fixable issues detected in static config.");
    }
    return {
      fixable: true,
      changes,
      fixedJson: JSON.stringify(parsed, null, 2),
    };
  }

  function estimateTokenBudget(servers, toolMap) {
    const serverNames = Object.keys(servers || {});
    const breakdown = [];
    let totalTools = 0;
    let totalTokens = 0;

    for (const sName of serverNames) {
      const explicitTools = (toolMap && toolMap[sName]) || [];
      const estimatedCount = explicitTools.length > 0 ? explicitTools.length : 8;
      const isEstimated = explicitTools.length === 0;
      const avgTokensPerTool = 210;
      const tokens = estimatedCount * avgTokensPerTool;
      totalTools += estimatedCount;
      totalTokens += tokens;
      breakdown.push({
        server: sName,
        toolCount: estimatedCount,
        isEstimated,
        tokens,
      });
    }
    const pctOf200k = Number(((totalTokens / 200000) * 100).toFixed(1));
    let risk = "LOW";
    if (totalTokens >= 25000) risk = "HIGH";
    else if (totalTokens >= 10000) risk = "MEDIUM";
    return { totalServers: serverNames.length, totalTools, totalTokens, pctOf200k, risk, breakdown };
  }

  function checkConfigText(rawText, options) {
    const opts = options || {};
    const client = String(opts.client || "cursor").toLowerCase();
    const configLabel = String(opts.configLabel || (client === "vscode" ? ".vscode/mcp.json" : "mcp.json"));
    const redact = !!opts.redact;
    const toolMap = opts.toolMap || {};

    const findings = [];
    const add = (level, check, server, message, suggestion) => {
      const hint = level === WARN || level === FAIL ? defaultHint(check, message, suggestion) : "";
      findings.push({
        level,
        check,
        server,
        message: redactPaths(message, redact),
        hint: redactPaths(hint, redact),
      });
    };

    const textRaw = String(rawText || "");
    if (!textRaw.trim()) {
      add(FAIL, "json", "-", "config is empty", 'Paste your mcp.json or claude_desktop_config.json with a top-level "mcpServers" object');
      return finalizeReport(configLabel, findings, null, toolMap, textRaw, client, redact);
    }

    let text = textRaw;
    if (text.startsWith("\uFEFF")) {
      add(WARN, "json", "-", "UTF-8 BOM detected", "Save the file as UTF-8 without BOM");
      text = text.slice(1);
    }

    let data;
    try {
      data = JSON.parse(text);
    } catch (e) {
      if (/,\s*[}\]]/.test(text)) {
        add(FAIL, "json", "-", "trailing comma detected in JSON", "Remove trailing commas");
      }
      const loc = computeJsonErrorLocation(text, e);
      add(
        FAIL,
        "json",
        "-",
        `invalid JSON at line ${loc.line} column ${loc.column}: ${loc.msg}; line=${loc.line}, column=${loc.column} in config ${configLabel}`,
        `Fix the JSON syntax at line ${loc.line}, column ${loc.column}`
      );
      return finalizeReport(configLabel, findings, null, toolMap, textRaw, client, redact);
    }

    const rootKey =
      data && typeof data === "object" && !Array.isArray(data) && !("mcpServers" in data) && "servers" in data && client === "vscode"
        ? "servers"
        : "mcpServers";

    if (!data || typeof data !== "object" || Array.isArray(data) || !(rootKey in data)) {
      add(
        FAIL,
        "json",
        "-",
        "missing mcpServers root key",
        client === "vscode"
          ? 'Add a top-level "servers" (VS Code) or "mcpServers" object'
          : 'Add a top-level "mcpServers" object (tip: switch Client to VS Code if checking .vscode/mcp.json with "servers")'
      );
      return finalizeReport(configLabel, findings, null, toolMap, textRaw, client, redact);
    }

    const servers = data[rootKey];
    if (!servers || typeof servers !== "object" || Array.isArray(servers) || Object.keys(servers).length === 0) {
      add(WARN, "json", "-", `${rootKey} is empty or not an object`, "Define at least one server");
      return finalizeReport(configLabel, findings, {}, toolMap, textRaw, client, redact);
    }

    add(PASS, "json", "-", `JSON valid and ${rootKey} present`);

    for (const [name, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) {
        add(FAIL, "server", name, "server entry is not an object");
        continue;
      }
      const url = cfg.url || cfg.serverUrl;
      const env = cfg.env && typeof cfg.env === "object" && !Array.isArray(cfg.env) ? cfg.env : {};
      const headers = cfg.headers && typeof cfg.headers === "object" && !Array.isArray(cfg.headers) ? cfg.headers : {};

      // env checks (strictly masked)
      for (const [key, val] of Object.entries(env)) {
        const sval = val === null || val === undefined ? "" : String(val);
        if (sval === "") {
          add(WARN, "env", name, `env ${key} is empty (value masked: '')`, `Set ${key} in the environment or config`);
        } else if (looksLikePlaceholder(sval)) {
          add(FAIL, "env", name, `env ${key} looks like a placeholder (value masked: ***)`, `Replace the placeholder for ${key} with a real value kept out of reports`);
        } else {
          add(PASS, "env", name, `env ${key} is set (value masked: ***)`);
        }
      }

      // headers checks (strictly masked)
      for (const [key, val] of Object.entries(headers)) {
        const sval = val === null || val === undefined ? "" : String(val);
        if (sval === "") {
          add(WARN, "headers", name, `header ${key} is empty (value masked: '')`, `Set a valid value for header ${key} or remove it`);
        } else if (looksLikePlaceholder(sval)) {
          add(FAIL, "headers", name, `header ${key} looks like a placeholder (value masked: ***)`, `Replace the placeholder in header ${key} with a real credential kept out of reports`);
        } else {
          add(PASS, "headers", name, `header ${key} is set (value masked: ***)`);
        }
      }

      if (url) {
        const sUrl = String(url).trim();
        if (!URL_SCHEME_RE.test(sUrl)) {
          add(FAIL, "http", name, `invalid endpoint URL (missing http:// or https:// scheme): ${sUrl}`, "Use a full http:// or https:// URL for remote MCP servers");
        } else {
          add(PASS, "http", name, `remote endpoint URL syntax valid (${sUrl}); run CLI locally to live-probe HTTP/TLS`);
        }
      } else {
        const command = cfg.command;
        const args = Array.isArray(cfg.args) ? cfg.args : [];
        if (!command) {
          add(FAIL, "command", name, "no command and no url/serverUrl", "Add a stdio command or an HTTP url");
        } else {
          const cmdStr = String(command);
          const cmdBase = baseName(cmdStr);
          if (cmdStr.includes("/") || cmdStr.includes("\\")) {
            if (!isAbsolutePath(cmdStr)) {
              add(WARN, "command", name, `command uses a relative path: ${cmdStr}`, "Use an absolute path; GUI apps have no fixed working directory");
            } else {
              add(PASS, "command", name, `command uses an absolute path: ${cmdStr}`);
            }
          } else if (GUI_PATH_SENSITIVE_CMDS.has(cmdBase)) {
            const rec = RECOMMENDED_PATHS[cmdBase] || `/opt/homebrew/bin/${cmdBase}`;
            add(
              WARN,
              "command",
              name,
              `bare command "${cmdStr}" risks ENOENT in GUI apps (Cursor/Claude Desktop often do not inherit Homebrew/NVM/~/.local/bin PATH)`,
              `Run \`which ${cmdStr}\` in a terminal and replace "command": "${cmdStr}" with its absolute path (e.g. "${rec}")`
            );
          } else {
            add(
              WARN,
              "command",
              name,
              `bare command "${cmdStr}" cannot be verified from the browser; run CLI locally to confirm it exists on PATH`,
              `Run \`which ${cmdStr}\` locally and prefer an absolute path in GUI client configs`
            );
          }

          for (const a of args) {
            const sa = String(a);
            if (shouldSkipArgPathCheck(sa, cmdBase)) continue;
            const looksPath = sa.includes("/") || sa.includes("\\") || endsWithScriptExt(sa);
            if (!looksPath) continue;
            if (!isAbsolutePath(sa)) {
              add(WARN, "args", name, `relative path argument risks failure in GUI apps (no fixed cwd): ${sa}`, "Use an absolute path for local script arguments");
            } else {
              add(PASS, "args", name, `absolute path argument: ${sa}`);
            }
          }
        }
      }

      // Optional tool-name checks if user provided tool names for this server
      const serverTools = toolMap[name];
      if (Array.isArray(serverTools) && serverTools.length > 0) {
        for (const tf of validateToolNames(name, serverTools)) {
          add(tf.level, tf.check, tf.server, tf.message, tf.hint);
        }
      }
    }

    // Also validate any toolMap keys not matching servers (e.g. standalone tool tester)
    for (const [sKey, tList] of Object.entries(toolMap || {})) {
      if (!(sKey in servers) && Array.isArray(tList) && tList.length > 0) {
        for (const tf of validateToolNames(sKey, tList)) {
          add(tf.level, tf.check, tf.server, tf.message, tf.hint);
        }
      }
    }

    return finalizeReport(configLabel, findings, servers, toolMap, textRaw, client, redact);
  }

  function finalizeReport(configLabel, findings, servers, toolMap, rawText, client, redact) {
    const counts = { PASS: 0, WARN: 0, FAIL: 0 };
    for (const f of findings) counts[f.level] = (counts[f.level] || 0) + 1;
    const exitCode = counts.FAIL > 0 ? 1 : 0;
    return {
      version: VERSION,
      config: redactPaths(configLabel, redact),
      counts,
      exitCode,
      findings,
      fixPreview: buildFixPreview(rawText, client),
      budgetPreview: estimateTokenBudget(servers || {}, toolMap || {}),
    };
  }

  function renderTextReport(report) {
    const lines = [`Config: ${report.config}`];
    for (const f of report.findings) {
      let line = `[${f.level}] (${f.check}) ${f.server}: ${f.message}`;
      if (f.hint) line += ` | hint: ${f.hint}`;
      lines.push(line);
    }
    lines.push(`Summary: PASS=${report.counts.PASS} WARN=${report.counts.WARN} FAIL=${report.counts.FAIL} exit=${report.exitCode}`);
    return lines.join("\n");
  }

  return {
    VERSION,
    PASS,
    WARN,
    FAIL,
    looksLikePlaceholder,
    shouldSkipArgPathCheck,
    validateToolNames,
    checkConfigText,
    renderTextReport,
    buildFixPreview,
    estimateTokenBudget,
  };
});
