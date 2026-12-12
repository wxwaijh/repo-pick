# 开源仓 / Skill 准入安检盖章单（`repo-shield` v2.1 交付模板）

> 原则：安全结论**仅对实际扫描的 40 位 Commit SHA 或当前本地快照有效**；三维度严格独立呈报，绝不拿首道静态快筛未命中代替完整安全审计。

## 1. 受检目标与锁版锚点
- **目标仓库 / 本地路径**：`<owner/repo 或 本地目录>`
- **锁定 Commit SHA**：`<40 位 SHA / 本地快照时间>`
- **引入方式（来自选型/用户）**：整包复用 / 精准拆件（仅抽 `<N>` 个文件） / 独立安装 Skill·MCP / 仅扒骨架

## 2. 三维度独立安全核查

1. **① 首道静态快筛（`repo_safety.py`）**：
   - 状态：`NO_MATCH_IN_SCOPE` / `REVIEW` / `HIGH` / `CRITICAL` / `INCOMPLETE [HIGH_RISK|LOW_RISK]`
   - 已扫范围：`<总文件数（配置/文档 X 个，源码/脚本 Y 个）>`
   - 未覆盖范围：`<跳过的非执行噪音/二进制/超大文件/上限外文件 + 静态正则盲区>`
   - 关键告警摘要：`<逐条列出 HIGH / CRITICAL / REVIEW 项与核查结果>`
2. **② 本机专业 AST / 污点引擎**：
   - 状态：`DETECTED_READY（已检测到 NVIDIA SkillSpector / agent-audit / snyk agent-scan）` ｜ `NOT_INSTALLED（未安装，不静默安装）`
3. **③ 人工与模型 10 维源码语义复核**（未逐行审阅部分如实写明）：
   - [ ] 核心入口行为与简介一致，无越权读取密钥、主目录或 Agent 记忆/配置
   - [ ] 网络外发目标公开可解释，无隐蔽回传、无持久化自启/自改写
   - [ ] 若含 `.claude/` / `.mcp.json` / `.vscode/` / `.devcontainer/` / `.husky/` / `package.json` 钩子 / `setup.py` / `pyproject.toml` / `.gitmodules` / `CLAUDE.md` / `AGENTS.md`，已逐行人工核查
   - [ ] 外部依赖与拉取命令已锁死确切版本或 40 位 Commit SHA
   - **未审/待确认项**：`<诚实列出未阅读文件，必要时在隔离沙箱试跑>`

## 3. 准入盖章裁决（三选一）
- [ ] **APPROVE（准许引入/拆件）**：附锁版锚点与注意事项
- [ ] **CAUTION（附条件放行）**：例如仅提取已逐行审清的 `<具体文件列表>`，或禁止执行 `postinstall`（加 `--ignore-scripts`）并在沙箱试跑
- [ ] **REJECT（拒绝引入）**：说明命中的高危风险与替代建议
