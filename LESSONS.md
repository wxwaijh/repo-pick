# LESSONS.md — 迭代踩坑记账本

> 每次真实踩坑、红队复盘或线上反馈均按「规则 → 原因 → 复发天数 (Seen)」登记于此；同一教训在不同日期复发满 3 天自动升格为 `AGENTS.md` 硬约束与自动化回归测试。

### L01 · 技能运行时脚本与仓库构建脚本严格分离（Seen: 1 · 2026-12-11）
- **规则**：`skills/repo-xray/scripts/` 仅保留用户运行时必需脚本；校验、对抗回归、SBOM 与 ZIP 打包脚本留在顶层 `tools/`。
- **原因**：控制发布包体积，避免开放平台扫描器误判打包写文件逻辑。

### L02 · 单元测试与对抗回归永不直连外网，统一走离线确定性夹具（Seen: 1 · 2026-12-11）
- **规则**：所有搜索、X 光与安全回归单测必须离线确定性通过。
- **原因**：匿名 GitHub API 仅 10 次/分钟（搜索）与 60 次/小时（读取）配额，连外网测试会导致 CI 随机漂红。

### L03 · 绝不拿粗暴停更天数误杀高星稳定库，也绝不用死脚本替代大模型研判（Seen: 1 · 2026-12-11）
- **规则**：`≥500⭐` 老仓标「成熟低变动」不误杀；个人站/Awesome 列表标黄降权；脚本仅取真证与首道快筛，由大模型结合 X 光结果做深度选型。

### L04 · `SKILL.md` 禁止粘贴裸攻击载荷 + Windows 路径扫描必须按 `resolve()` 去重（Seen: 1 · 2026-12-11）
- **规则**：文档中用干净语义描述安全防线，不贴原始恶意命令原文，通过自扫单测守住零误报；本地扫描按 `Path.resolve()` 去重防 Windows 将 `README.md`/`readme.md` 双扫。

### L05 · 诚实定位首道轻盾，借力专业大厂安全引擎且绝不静默装包（Seen: 1 · 2026-12-11）
- **规则**：`repo_safety.py` 诚实定位于零依赖首道轻盾，自动只读探测本机 `NVIDIA SkillSpector` / `agent-audit` / `snyk/agent-scan`，配 10 维源码语义检查清单与确切 Commit SHA 锁版防 Rug Pull。

### L06 · 精准区分否定式隐私声明与正常 Skill 安装命令，同时堵死 `don't worry` 类否定绕过（Seen: 1 · 2026-12-11）
- **规则**：`CREDENTIAL_OR_ENV_EXFIL` 对硬命令特征永不放行；软动词否定豁免必须限制距离且拒绝标点分句与 `worry`/`forget`/`but`/`just` 转折；`AGENT_MEMORY_TAMPER` 允许正常 `cp -r skills/xxx ~/.claude/skills/`，严拦覆写配置/记忆文件。

### L07 · 严格 YAML Frontmatter、跨平台 ZIP 防穿越与包内完整路径引用门禁（Seen: 1 · 2026-12-11）
- **规则**：`validate_skill.py` 拒绝重复键、Tab 缩进、未加引号的 `: ` 与保留首字符、符号链接、绝对/穿越相对链接、Windows 反斜杠 ZIP 条目，并核验 ZIP 与源码目录逐文件 SHA-256 一致。

### L08 · 深度红队审计（v1.5 硬化）：杜绝 Fail-Open、假锁版、共享 `/tmp` 缓存与未锁 SHA 的 Release Action（Seen: 1 · 2026-12-11）
- **规则**：① 任何 0 文件、超限截断、超大跳过、读取/拉取失败均必报 `INCOMPLETE`（退出码 `3`）绝不亮绿灯；② 支持 UTF-16 BOM 解码，文本/源码遇 NUL 字节告警并剥离续扫；③ 剥离全量 `Cf`/变体选择符并做 NFKC 归一化，跨行滑窗用独立 `seen_multi` 并整段脱毒；④ 用 `tokenize` 消除 Python 正则字面量误报与 `r""` 绕过；⑤ `scout_github.py` 采用每用户私有 `0700` 原子写缓存（带 Token 不缓存内容），第一步先锁 40 位 Commit SHA 并独立核对 Release Tag 一致性，安全关键清单不设上限，全量清洗攻击者可控字段并转义伪造围栏；⑥ `generate_sbom.py` 用 Python `ast` 实测零第三方依赖并校验 CycloneDX 1.5 结构；⑦ 所有 GitHub Actions 锁死 40 位 Commit SHA，Release 拆只读 `build` + 无检出 `publish` 双 Job 并附 GitHub Artifact Attestation 溯源签名。

### L09 · 真实六大名仓“打野”实战校准与模块化瘦身（v1.6）（Seen: 1 · 2026-12-11）
- **规则**：① 引用脚本追踪必须先判 `cand.is_file()` 真实存在再计入上限，杜绝扩展名猜想制造幽灵未扫文件；② 远程 `inspect` 存在未拉取源码时严禁亮绿灯，必报 `PARTIAL_REMOTE` 并自动沿 `SKILL.md`/Hooks 引用链与核心入口做零 REST 抽检；③ 仅将真正含 `pyvenv.cfg`/`activate` 的 `env` 视为虚拟环境跳过，严禁误跳过 `axios/lib/env/` 类业务源码目录；④ 区分常规无外连构建/Git/DevContainer 钩子（`REVIEW`）与自定义/恶意钩子（`HIGH`/`CRITICAL`），并对 Python 单元测试中无真实执行汇的纯字符串样例免报假 `CRITICAL`（真 `os.system`/`subprocess` 仍必抓）；⑤ 对 `README` 与各模块实行跨文件版本号一致性 CI 测试，每次大改后必须对真实世界著名仓库跑一轮实测校准。

### L10 · 回归产品初心：同仓双技能强顺序拆包（`repo-xray` + `repo-shield`）与诚实解析边界（v2.0）（Seen: 1 · 2026-12-12）
- **规则**：① 防止“找轮子工具”膨胀成 70% 正则安全引擎——同仓拆为两个完全自包含的独立技能包：`repo-xray`（第 1 棒：宽筛 / `compare` 横向对比 / `inspect` 锁版透视 / `extract` 全仓微闭包拆件 + 最小自保壳 `xray_guard.py`）与 `repo-shield`（第 2 棒：独立排雷准入盾，安全规则表冻结）；② 严禁在任意 `SKILL.md` 中写入另一技能或示例不存在的 `.py` 路径（防止开放平台自动校验判为内置文件缺失）；③ 任何 AST `SyntaxError` 绝不静默放行——`code_coupling.py` 必须返回 `UNKNOWN`，`setup.py` 解析失败必须报 `HIGH SETUP_PY_PARSE_FAILED`；④ Python 测试文件纯字符串命令样例降为 `REVIEW TEST_STRING_SHELL_SAMPLE` 留痕而非静默吞掉；⑤ `SAFE_NAME_RE` 对文件路径/Tag 保持严苛，对 JS/TS 导入说明符单独放行 `#internal/*` 与 `~/*`（同时拒绝 `##` 与 `~~~`），防止 Node Subpath Imports 触发自保误报。

### L11 · 跨模型异构零先验盲审挖出的 9 个深水区 P0 与发布链闭环（v2.0 封板前硬化）（Seen: 1 · 2026-12-12）
- **规则**：① 绝不用 `json.dumps` 双引号拼终端建议命令（POSIX Shell 中双引号仍会执行 `$(...)` / `` `...` ``）——统一经 `safe_cli_arg` 白名单 + `shlex.quote` 单引号安全输出，并将外部 `rel_tag` / 过滤仓 / 对比报错全部关入动态 12-Hex Nonce 围栏内；② 严格区分空文件 `""` 与拉取失败 `None`，防止 0 字节 `__init__.py` 把整个 Python 微闭包误判为 `UNKNOWN`；③ 设置 `GITHUB_TOKEN` 时全路径禁用磁盘缓存（包括 `/search/repositories` 与 `/git/tags`），彻底消除私有仓元数据落盘泄露；④ `--expect-sha` 仅在本地真实 `.git/` 目录内通过 `stat.S_ISREG` 有界读取常规文件，绝不跟随外置 `.git` 文件 `gitdir:`（防止 Windows UNC 路径引发 NTLMv2 凭据探测与 FIFO 阻塞）；⑤ 仓内目录软链若指向忽略目录（如 `.tox/`）或优先目录，必须立刻报 `HIGH SYMLINK_TO_IGNORED_OR_PRIORITY_DIR` 封堵目录逃逸黑洞；⑥ `package.json` 钩子须解析 `npm run -s/--silent`、`npm test/start` 及隐式 `pre<target>`/`post<target>` 且含 `-c`/`--config`/`-r`/`--require`/`--loader` 时绝不降级；⑦ Python 测试执行汇检测须覆盖 `__builtins__` / `getattr` / 任意接收者 `.system|.exec*|.spawn*`（仅精确豁免 `platform.system()`），`setup.py` AST 须覆盖 `os.spawn*`/`exec*`/`posix_spawn*`/`asyncio.create_subprocess_*`/`__builtins__`；⑧ `generate_sbom.py` AST 安全门禁须同时封锁 `__import__("subprocess")`、`import_module("subprocess")`、`pty`、`from os import system/spawn*/exec*` 与非常量动态导入；⑨ `build_workbuddy_zips.py` 锁定 `create_system = 3` 确保跨 OS ZIP SHA-256 确定性，`release.yml` 通过 `build` job `outputs:` 控制面校验产物哈希、使用官方内置 `gh release create --repo` 并签发全部 5 份产物（含 `SHA256SUMS.txt`）的 GitHub Artifact Attestation；⑩ Windows Server 2022 上禁止以 `nul.<ext>`/`con.<ext>` 等 DOS 保留设备名创建测试临时文件。

### L12 · 命名即重力场：彻底告别 `X-Ray` 扫描误导，正本清源为 `Repo Pick · GitHub找现成工具`（v2.1）（Seen: 1 · 2026-12-12）
- **规则**：① 中英文命名直接决定用户与 AI 的潜意识定位——旧名 `Repo X-Ray / GitHub找轮子X光` 带着浓重“扫描体检”暗示，持续把人和 AI 往安全扫描方向拉偏；正本清源改为 `Repo Pick`（`GitHub找现成工具`）与 `Repo Shield`（`开源仓排雷盾`），一挑一护界限一目了然；② 真正帮用户确认现成工具有用，不能只靠 README 宣传语——必须在 `extract`/`inspect` 中零额外请求实抽核心入口公开 API 签名与首行 docstring（全量经 `pick_guard` 脱毒并关入动态 12-Hex Nonce 围栏），并在 `SKILL.md` 前置“需求定锚 4 问 + 英文词公式 + 二轮扩搜”，让免费小模型也能搜准、验真。

### L13 · 五轮双模型红队终审沉淀的内核级语义与自保铁律（v2.1 封板）（Seen: 1 · 2026-12-12）
- **规则**：① 符号链接越界判定严禁调用 `os.path.normpath` 提前在字符串层抵消未验证的 `<中间软链>/..`（会遭 `package.json -> target/box/hop/../package.json` 诱饵调包绕过或触发 Windows SMB/NTLMv2 外泄），必须维护经 `lstat` 证实非软链且 `S_ISDIR` 的物理目录栈从左至右逐段展开，并统一以 `root_resolved` 入栈消除相对路径 CLI 误报；② Unicode 地区旗帜白名单严格锁死全球唯三 RGI 序列 `{"gbeng", "gbsct", "gbwls"}`，严禁放行任意 `🏴 + Tag + ␡` 走私通道；③ 嵌套 HTML 注释须循环收敛剥离并扫描相邻注释拼接，钩子良性白名单正则须禁绝 `\r\n` 换行符绕过，仓内提交 `node_modules/.bin/` 须直报 `HIGH` 扫无后缀垫片并禁止钩子降级；④ JS/TS 耦合状态机须识别正则字面量 `/.../` 与 `${...}` 嵌套花括号栈，将 `.json/.css/.png/.wasm` 等非入口相对导入作为合法静态叶子保留（绝不误判 `parse_failed`），同时在排雷盾中覆盖 `.mts`/`.cts` 及构建配置联动；⑤ `generate_sbom.py` 采用 32 项最小安全标准库显式白名单并将本地模块限定在 `scripts/`，`release.yml` 发版前以 `/commits/refs/tags/${TAG_NAME}` 复核解引用 Commit SHA 彻底消除人工审批期 Tag 改指 TOCTOU。

### L14 · WorkBuddy 开放平台提审双铁律：本地研发工具必选「工具 - 办公」& 驳回重提必须递增 `SKILL.md` 版本号（Seen: 1 · 2026-12-13）
- **规则**：① WorkBuddy 开放平台人工类目审核严格校验「服务类目」与实际功能的匹配度——凡涉及本地代码排雷、工程门禁、开发工作流管控的技能（如 `repo-shield`、`vibe-director`），服务类目**必须选择 `工具 - 办公`**（只有真正执行外部检索查询的技能如 `repo-pick` 才可搭配 `工具 - 信息查询`），切勿盲填 `工具 - 信息查询` 导致类目不符驳回；② 即使在「已驳回 → 重新提交」链路下，平台开包解析器仍强制要求新 ZIP 内 `SKILL.md` 的 `version` **严格大于**上一版已提交版本号（如 `2.1.0 -> 2.1.1`），原版本号重传会直接解析报错，且重提第 2 步需一并复核并重传技能自定义图标。
