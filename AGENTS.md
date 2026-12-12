# AGENTS.md — `repo-pick` 套件协作宪法与社区 PR 处理守则

任何人类或 AI Agent 在本仓库修改代码、处理 Issue 或评审社区 PR 前，**必须先读本文件与 [LESSONS.md](LESSONS.md)**。

## 1. 核心架构红线（已拍板决策，严禁回退）

1. **双技能强顺序架构与严格边界（v2.1 彻底正本清源）**：
   - `skills/repo-pick/`（`GitHub找现成工具` · `Repo Pick`）：**第 1 棒 · 找现成、比选、验接口与拆零件**，100% 聚焦需求定锚 4 问、GitHub 宽筛与二轮扩搜（`search`）、多仓横向对比（`compare`）、Commit SHA 锁版骨架测绘（`inspect`）与全仓最小可剥离微闭包 + 源码入口公开 API 签名速览（`extract`）；仅保留最小自保壳 `pick_guard.py` 防外部 README/元数据/API 注释提示词注入反杀，**绝不越界堆叠重型安全规则，也绝不把测绘完成包装成“安全绿灯”**；所有报告强制衔接第 2 棒 `repo-shield`。
   - `skills/repo-shield/`（`开源仓排雷盾` · `Repo Shield`）：**第 2 棒 · 独立准入排雷盾**，可单独运行于任何陌生仓库或第三方 Skill，也可无缝承接 `repo-pick` 选型后的克隆前安检与三维度盖章（`APPROVE` / `CAUTION` / `REJECT`）；静态安全规则表已冻结，仅修实测 Bug 或明确误报/漏报，严禁无休止堆正则。
   - **禁止跨包 `.py` 文件名引用**：任何技能的 `SKILL.md` 与 `templates/` 中严禁出现另一个技能包内的 `.py` 文件路径（防止开放平台自动校验误判为内置文件缺失），跨技能衔接统一只写技能名（`repo-pick` / `repo-shield`）。
2. **双包运行时零第三方依赖 & 零子进程执行**：`skills/repo-pick/scripts/` 与 `skills/repo-shield/scripts/` 均仅允许使用最小安全白名单内的 Python 3 标准库（由 `tools/generate_sbom.py` 的 AST 扫描双包作为语法级防误用门禁，采用标准库白名单 `ALLOWED_RUNTIME_STDLIB_MODS` 并拦截 `subprocess` / `pty` / `ctypes` / `pickle` / `marshal` / `os.system|spawn*|exec*` / `import *` / 非常量动态导入；社区恶意 PR 仍须人工审查）；探测本机专业扫描器仅用只读 `shutil.which`。
3. **只读最小网络权限与私有 FIFO 缓存隔离**：`scout_github.py` 仅向 `api.github.com` 与 `raw.githubusercontent.com` 发起只读 HTTPS GET 请求（跨主机或降级重定向剥离 `Authorization` 头，带 `GITHUB_TOKEN` 时所有 REST/Raw 路径完全禁用磁盘缓存防私仓落盘），匿名模式私有 `0700` 缓存原子写入并按最旧时间 FIFO 回收（上限 200 文件 / 15 MB / 24h）。
4. **全链路 SHA 锁版 × 诚实启发式口径 × 宁报 `INCOMPLETE`/`UNKNOWN` 绝不假乐观**：
   - `repo-pick` 解析失败（`SyntaxError`）必标 `UNKNOWN`，含动态导入或递归树截断/失败必明示，绝不误报“单文件零耦合”；
   - `repo-shield` 扫描 0 文件、配置解析失败、超大文件跳过、超上限截断均必报 `INCOMPLETE`（区分 `HIGH_RISK` / `LOW_RISK`）或 `REVIEW` / `HIGH`，绝不静默亮绿灯；
   - 所有外部不可信目录树、清单、实抽 API 签名/docstring 与 README 均用**一次性随机 12 位 Hex Nonce 围栏**隔离，围栏外字段先经白名单清洗。
5. **模块化体量纪律 + 离线单测 + 对抗回归 + 双包自扫零误报**：单元测试与对抗回归集永不连外网且含双技能跨文件版本号一致性门禁；`skills/repo-pick/` 与 `skills/repo-shield/` 经 `repo_safety.py --strict` 自扫必为 `🟢 NO_MATCH_IN_SCOPE`，根文档 `README.md` / `README_EN.md` 不得触发 `HIGH`/`CRITICAL` 误报。
6. **双 WorkBuddy ZIP & Release 供应链规范**：`tools/build_workbuddy_zips.py` 固定 `create_system = 3` 并统一文本 LF 换行产出两份同一 runner 环境下可复现的自包含独立 ZIP（`repo-pick-workbuddy.zip` 与 `repo-shield-workbuddy.zip`，根目录直见 `SKILL.md`、逐文件 SHA-256 与源码一致）与两份 AST 实测 CycloneDX 1.5 SBOM（`repo-pick.cdx.json` 与 `repo-shield.cdx.json`）；所有 GitHub Actions `uses:` 必须锁定 40 位 Commit SHA，Release 拆分为只读 `build` 与无检出 `publish` 双 Job，由 `publish` 依据 `build` 控制面 `outputs` 复验 SHA-256 后对全部 5 份产物（含 `SHA256SUMS.txt`）签发 GitHub Artifact Attestation 并通过官方内置 `gh release create` 发版。

## 2. 社区 PR 先查害再审功能（Look for Harm First）

在本地运行或合并任何外部 PR 前先扫 diff；命中以下任意一条**立刻急停交维护者人工审查**：
- 修改 `.github/workflows/`、发版脚本、权限声明、Action SHA 或密钥引用；
- 新增 `api.github.com` / `raw.githubusercontent.com` 以外的网络请求、外发上传或环境变量/凭据目录读取；
- 引入第三方依赖、符号链接、二进制/混淆块、动态执行（`eval`/`exec`/`subprocess`）或静默安装命令；
- 回退第 1 节已拍板的架构红线（如重新把重型安全引擎塞回 `repo-pick`，或放宽 `UNKNOWN`/`INCOMPLETE` 门禁）。

## 3. 交付与发版门禁

```bash
python -B -m unittest discover -s tests -v
python -B tools/run_security_eval.py
python -B tools/build_workbuddy_zips.py --out-dir dist
python -B tools/validate_skill.py skills/repo-pick --zip dist/repo-pick-workbuddy.zip
python -B tools/validate_skill.py skills/repo-shield --zip dist/repo-shield-workbuddy.zip
python -B tools/generate_sbom.py --zip dist/repo-pick-workbuddy.zip --skill-dir skills/repo-pick --out dist/repo-pick.cdx.json
python -B tools/generate_sbom.py --zip dist/repo-shield-workbuddy.zip --skill-dir skills/repo-shield --out dist/repo-shield.cdx.json
python -B skills/repo-shield/scripts/repo_safety.py skills/repo-pick --strict
python -B skills/repo-shield/scripts/repo_safety.py skills/repo-shield --strict
```
- 打 `v*` 标签由 `.github/workflows/release.yml` 校验 `tag == repo-pick SKILL.md version == repo-shield SKILL.md version == pick_guard.VERSION == safety_rules.VERSION` 且提交位于 `origin/main` 历史后，在只读 `build` Job 完成全量验证与确定性打包，再由无仓库代码检出的 `publish` Job 复验控制面 SHA-256、签发 `actions/attest-build-provenance` 并发布附带双 ZIP、双 SBOM 与 `SHA256SUMS.txt` 的 GitHub Release。
- 借用社区贡献者补丁、思路或样例时，commit 强制附 `Co-authored-by: <name> <email>`。
