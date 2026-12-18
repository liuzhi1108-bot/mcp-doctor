# mcp-doctor（中文说明）

[English README](README.md)

一个零依赖的 Python 命令行工具，几秒钟就能诊断出 [Model Context Protocol（MCP）](https://modelcontextprotocol.io/) 服务器配置的问题，支持 **Cursor**、**Claude Desktop**、**Claude Code**、**Windsurf**、**VS Code** 和 **Antigravity**。

![mcp-doctor demo](assets/demo.gif)

## v0.4.0 更新说明

- **消除 npm 作用域包与 URL 误报** —— `npx -y @modelcontextprotocol/server-filesystem`、`uvx owner/repo`、CLI 参数和 `https://...` 不再被误判为「相对路径风险」。
- **真正抓出 GUI `$PATH` 陷阱（macOS / Linux）** —— 当裸命令（`npx`、`uvx`、`node` 等）解析到 NVM / Homebrew / `~/.local/bin` / conda 等 GUI 应用不继承的路径时，主动报 `WARN` 并直接给出可粘贴的绝对路径。
- **跨平台 `--probe` + 跳过服务端通知 + 重名工具检测** —— 弃用仅限 POSIX 的 `select()` 管道读取，现已兼容 Windows；自动跳过服务端合法的 JSON-RPC 通知消息防止 `tools/list` 漏读；新增重名工具 `FAIL` 检测。
- **支持带鉴权 `headers` 的远程 HTTP/SSE 探测与脱敏** —— 检查 `headers` 占位符（如 `Bearer YOUR_API_KEY`），终端与 `--json` 输出严格打码，并在 HTTP 探测时真实携带请求头。
- **扩展客户端发现与输出降噪** —— 自动发现项目级 `.mcp.json`、`.cursor/mcp.json`、`.vscode/mcp.json`（兼容 `"servers"` 根节点）、`~/.claude.json` 与 `~/.gemini/config/mcp_config.json`；修复合法 JSON 字符串含 `",}"` 误报尾逗号；消除终端重复打印同一段 `fix:`/`hint:`；新增 `--version`。

## v0.3.0 更新说明

- **报告恒打印实际读取的 config 路径** —— 每份报告开头都会写明实际读取的配置文件路径；JSON 解析失败时给出精确的行号/列号，可以直接定位到出错位置。
- **工具名长度检查拆分显示** —— 检查结果分开给出 `server_prefix_len + tool_name_len = combined_len`，不再只报一个总数。组合长度超过 **60（Cursor）** 或 **64（Claude）** 时给出 WARN（解决办法是缩短 server key；哈希截断的名字仍可能触发客户端界面的警告，报告里会注明）。原有 128 字符检查保持不变。
- **新增 `--verbose`** —— 显示每个配置文件的修改时间（mtime）和 12 位短 sha256，确认读到的就是你以为的那份文件。

## 为什么需要它？

大多数 MCP 配置失败，都栽在同一批"静默陷阱"上：

- GUI 应用（Cursor、Claude Desktop）不继承终端的 `$PATH`，导致 `npx` / `uvx` 找不到
- 相对路径依赖工作目录，而 GUI 应用的工作目录不可预测
- JSON 不合法：尾逗号、UTF-8 BOM
- `env` 里留着占位符 API 密钥
- `stdio` 服务器往 `stdout` 打调试日志（`console.log` / `print`），破坏 JSON-RPC 帧

mcp-doctor 在本地把这些问题全部查出来，不用装任何第三方依赖。

## 快速上手

需要 Python 3.9+（只用标准库）：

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

## 检查什么（v0.2.0）

1. **配置发现与 JSON 卫生** —— 无效 JSON、尾逗号、BOM、缺少 `mcpServers`
2. **命令解析** —— 确认 `stdio` 命令在 `$PATH` 上存在，并针对 GUI `$PATH` 陷阱给出 `which` 修复提示
3. **路径与脚本校验** —— 标记相对路径和不存在的本地入口脚本
4. **环境变量与密钥卫生** —— 标记空值和占位符（如 `YOUR_API_KEY`、`xxx`），真实密钥在终端和 `--json` 输出中一律打码
5. **HTTP / SSE 端点探测** —— 对 `url` / `serverUrl` 型服务器做轻量连通性检查（默认 3 秒超时）
6. **主动 `stdio` 握手（`--probe`）** —— 发送真实的 MCP JSON-RPC `initialize` 请求，抓 `stdout` 污染，超时时干净地结束挂起的子进程
7. **`tools/list` 发现（`--probe`，v0.2.0）** —— 握手成功后在同一 `stdio` 进程上继续发 `tools/list`；服务器返回 `-32601`（未实现）或空工具列表时优雅降级，不崩溃
8. **工具名静默丢弃检查（`--probe`，v0.2.0）** —— 见下一节

## 128 字符超限检测

Claude Code 对外暴露工具时，工具名会带上前缀：`mcp__<server_name>__<tool_name>`。mcp-doctor 对 `tools/list` 返回的每个工具逐项检查：

- **字符集**：工具名必须匹配 `^[a-zA-Z0-9_-]+$`，含点、斜杠、空格等字符直接 `FAIL`
- **原始长度**：工具名本身超过 128 字符，`FAIL`
- **前缀预算**：原始名在 128 以内、但加上前缀后总长超过 128，只是 `WARN`（并给出"前缀 + 工具名 = 总长"的拆分）——因为这类工具可能会被 Claude Code **静默丢弃**，不报错、直接消失。解决办法：缩短配置里的 server key，或缩短工具名

公式：`len("mcp__") + len(server 名) + len("__") + len(tool 名) ≤ 128`，超了就可能丢工具。

## 示例输出

```text
Config: examples/bad-config.json
[PASS] (json) -: JSON valid and mcpServers present
[FAIL] (env) broken-server: env API_KEY looks like a placeholder (value masked: ***)
[FAIL] (command) broken-server: command not found on PATH: definitely-not-a-real-command-xyz
[WARN] (args) broken-server: relative path argument risks failure in GUI apps: ./relative/server.py
[FAIL] (http) remote-server: endpoint probe connection failed: ConnectionRefusedError
Summary: PASS=1 WARN=3 FAIL=3 exit=1
```

## 延伸资源

- 浏览器零安装在线体验（纯前端离线运行，数据不出浏览器）：本地打开 [`docs/index.html`](docs/index.html) 或在 GitHub Pages 启用 `/docs` 目录发布
- 免费速查表（PDF + Markdown，$0 随喜）：[MCP Troubleshooting Cheat Sheet](https://dagenuity.gumroad.com/l/rzjkeu) —— 8 大坑位速查、128 字符公式、四大客户端配置文件路径
- Pro 版：[mcp-doctor Pro](https://dagenuity.gumroad.com/l/jpmdx) —— 在免费版之上加 `--fix`（安全自动修复）、`--sync`（多 IDE 同步）、`--bundle`（脱敏导出）和 `--budget`（Token 预算审计）

## License

MIT
