/* Interactive widget glue for pSEO troubleshooting pages using McpDoctorWeb */
(function () {
  "use strict";

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function parseToolsInput(raw) {
    var map = {};
    var lines = String(raw || "").split(/\r?\n/);
    for (var i = 0; i < lines.length; i++) {
      var trimmed = lines[i].trim();
      if (!trimmed) continue;
      var colon = trimmed.indexOf(":");
      if (colon > 0) {
        var server = trimmed.slice(0, colon).trim();
        var names = trimmed.slice(colon + 1).split(/[,，\s]+/).map(function (s) { return s.trim(); }).filter(Boolean);
        if (server && names.length) {
          map[server] = (map[server] || []).concat(names);
        }
      }
    }
    return map;
  }

  window.runPageDiagnosis = function () {
    if (!window.McpDoctorWeb) return;
    var cfgEl = document.getElementById("config_input");
    var clientEl = document.getElementById("client_select");
    var toolsEl = document.getElementById("tools_input");
    if (!cfgEl || !clientEl) return;

    var report = window.McpDoctorWeb.checkConfigText(cfgEl.value, {
      client: clientEl.value,
      redact: true,
      toolMap: toolsEl ? parseToolsInput(toolsEl.value) : {}
    });

    document.getElementById("k_pass").textContent = report.counts.PASS;
    document.getElementById("k_warn").textContent = report.counts.WARN;
    document.getElementById("k_fail").textContent = report.counts.FAIL;
    var exitEl = document.getElementById("k_exit");
    exitEl.textContent = report.exitCode;
    exitEl.style.color = report.exitCode === 0 ? "var(--pass)" : "var(--fail)";

    var list = document.getElementById("findings_list");
    list.innerHTML = report.findings.map(function (f) {
      return (
        '<div class="finding ' + esc(f.level) + '">' +
          '<div class="f-top">' +
            '<span class="lvl ' + esc(f.level) + '">' + esc(f.level) + '</span>' +
            '<span class="f-meta">(' + esc(f.check) + ') <strong>' + esc(f.server) + '</strong></span>' +
          '</div>' +
          '<div>' + esc(f.message) + '</div>' +
          (f.hint ? '<div class="f-hint">hint: ' + esc(f.hint) + '</div>' : '') +
        '</div>'
      );
    }).join("");

    var fp = report.fixPreview;
    var fixJsonEl = document.getElementById("fix_json");
    if (fixJsonEl && fp) {
      fixJsonEl.textContent = fp.changes.join("\n") + "\n\n" + fp.fixedJson;
    }

    var bp = report.budgetPreview;
    var budgetEl = document.getElementById("budget_box");
    if (budgetEl && bp) {
      budgetEl.textContent =
        "Servers: " + bp.totalServers +
        " | Est. Tools: " + bp.totalTools +
        " | Est. Schema Overhead: ~" + bp.totalTokens.toLocaleString() +
        " tokens/turn (" + bp.pctOf200k + "% of 200k context · Risk: " + bp.risk + ")";
    }
  };

  window.loadPagePreset = function (mode) {
    var preset = window.PAGE_PRESETS && window.PAGE_PRESETS[mode];
    if (!preset) return;
    var cfgEl = document.getElementById("config_input");
    var toolsEl = document.getElementById("tools_input");
    var clientEl = document.getElementById("client_select");
    if (clientEl && preset.client) clientEl.value = preset.client;
    if (cfgEl) cfgEl.value = preset.config;
    if (toolsEl) toolsEl.value = preset.tools || "";
    window.runPageDiagnosis();
  };

  window.switchTab = function (tab) {
    ["fix", "budget"].forEach(function (k) {
      var btn = document.getElementById("tab_" + k);
      var pane = document.getElementById("pane_" + k);
      if (btn) btn.classList.toggle("active", k === tab);
      if (pane) pane.classList.toggle("active", k === tab);
    });
  };

  document.addEventListener("DOMContentLoaded", function () {
    var cfgEl = document.getElementById("config_input");
    var toolsEl = document.getElementById("tools_input");
    if (cfgEl) cfgEl.addEventListener("input", window.runPageDiagnosis);
    if (toolsEl) toolsEl.addEventListener("input", window.runPageDiagnosis);
    window.loadPagePreset("broken");
  });
})();
