<p align="center">
  <img src="assets/icon-repo-pick.png" width="120" alt="Repo Pick Icon" />
</p>

<h1 align="center">GitHub找现成工具 · Repo Pick (v2.1.0)</h1>

<p align="center">
  <strong>写代码前，先让 AI 去 GitHub 找已经造好的现成开源工具——横向比轻重与商用协议、直接从源码抽公开 API 验证“真能干活”、算清只拆核心功能要抄哪几个文件和多少行。</strong>
</p>

<p align="center">
  <a href="https://github.com/wxwaijh/repo-pick/actions/workflows/ci.yml"><img src="https://github.com/wxwaijh/repo-pick/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%E2%80%933.13%20Stdlib%20Only-green.svg" alt="Python 3.10-3.13 Stdlib Only" />
  <img src="https://img.shields.io/badge/Zero%20Dependencies-No%20Token%20Required-brightgreen.svg" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/Suite-repo--pick%20%2B%20repo--shield-orange.svg" alt="Repo Pick + Repo Shield" />
</p>

<p align="center">
  <a href="README_EN.md">English README</a> ·
  <a href="#为什么先用-repo-pick">为什么用它</a> ·
  <a href="#30-秒看懂找现成--横向比--看真实-api--算拆件清单">30 秒实测</a> ·
  <a href="#配套独立安全门禁repo-shield">配套排雷盾</a> ·
  <a href="#一分钟安装">一分钟安装</a> ·
  <a href="#本地验真与发版校验">发版校验</a>
</p>

---

## 为什么先用 `Repo Pick`？

让 AI 帮写功能时，最常遇到的四个坑：

| 没装之前（常见翻车现场） | 装上 `Repo Pick` 之后（先找现成、验真再拆） |
| :--- | :--- |
| **重复造轮子**：AI 埋头从零手搓上千行半成品，其实 GitHub 早有成熟方案 | **先搜再写 (`search`)**：先帮定锚需求与技术栈，再用英文工程词搜 GitHub（默认按相关度排序，保护高星经典库也不漏小众精品） |
| **轻重难分**：装进一个看着不错的库，才发现牵出一堆依赖或几千行巨无霸 | **多仓横向比 (`compare`)**：2~4 个同类候选一表排开体积、协议、依赖与可拆代码量，一眼看出谁最轻 |
| **轻信 README**：宣传写得天花乱坠，克隆下来才发现接口不对口或代码缠成一团 | **直抽真实 API + 拆件清单 (`extract`)**：**免 Token、单仓约 3 次 REST**，直接从入口源码提取公开函数/类签名，并算清搬走核心功能只需抄哪 N 个文件、共多少行 |
| **盲拉踩雷**：直接克隆运行陌生仓库，不小心踩中提示词注入或恶意安装钩子 | **配套排雷盾 (`repo-shield`)**：拍板克隆或拷码前，锁定确切 40 位 Commit SHA 交给独立技能 [`repo-shield`](skills/repo-shield/SKILL.md) 做本地排雷 |

---

## 30 秒看懂：找现成 → 横向比 → 看真实 API → 算拆件清单

纯 Python 3 标准库实现，零 `pip install`、零第三方依赖、免 Token 开箱即跑：

### 第 1 步 · 按需求去 GitHub 找现成工具 (`search`)

```bash
python skills/repo-pick/scripts/scout_github.py search \
  --query "lightweight date formatting library language:javascript" \
  --query "minimal markdown parser zero dependency" --min-stars 50
```

- 默认按相关度（`best-match`）每词拉取 20 条，结合质量分层与原始相关度排位排序，自动过滤禁用仓、标记降权 Awesome/教程合集、保护 `≥500⭐` 成熟稳定经典库；通过 Agent 技能使用时，命中不足会按指令降星补搜小众单文件好工具。

### 第 2 步 · 同类候选一表比出“谁最轻、谁最好拆” (`compare`)

拿前端最经典的日期库对比：`iamkun/dayjs` vs `moment/moment`：

```bash
python skills/repo-pick/scripts/scout_github.py compare iamkun/dayjs moment/moment
```

实测精简摘要（每仓约 **3 次 REST** + `raw.githubusercontent.com` 静态直拉，不占 REST 配额；raw 域名另有限流；真实 CLI 输出外层带动态随机 Nonce 围栏）：

```text
# GitHub 现成开源工具横向对比与可拆性矩阵（repo-pick v2.1.0）

- 对比数量：2 个仓库
- 🧩 最轻可拆件候选：iamkun/dayjs（4 文件 / 564 行 / 外包 0）

| 仓库 (锁版 SHA) | 语言 / Stars / 维护态 | 开源协议 | 仓体积 / 运行时依赖 | 入口最小可剥离微闭包 | 客观配置线索 / 自保态 |
| :--- | :--- | :--- | :---: | :--- | :--- |
| iamkun/dayjs (86949ca09f12) | JavaScript · ⭐ 48625 · 🟢 活跃维护 | MIT 🟢 商用友好 | 5798 KB / 根依赖 0 项 | 🟢 微闭包 src/index.js (4文件/564行, 外包0) | 🔵 常规结构（仍须过 repo-shield） |
| moment/moment (c2a703a4d84a) | JavaScript · ⭐ 47851 · 🟢 活跃维护 | MIT 🟢 商用友好 | 23264 KB / 根依赖 1 项 | 🟡 长单文件 moment.js (1文件/5917行, 外包0) | 🔎 1 项配置线索（交 repo-shield） |
```

### 第 3 步 · 看真实源码公开 API + 算清精确拷走清单 (`extract`)

不想引入整个大包，只想抄 `pallets/click` 里优雅的终端排版模块 `formatting.py`？

```bash
python skills/repo-pick/scripts/scout_github.py extract pallets/click --entry src/click/formatting.py
```

一次把 **① 要拷走的精确文件与行数**、**② 源码实抽的公开类/函数 API 签名**、**③ 开源协议署名义务** 全部列清（默认自动隔离 Python 父包 `__init__.py`，不会把整包牵连进来）：

```text
# 最小可剥离微闭包拆件蓝图：pallets/click

- 锁版锚点：已锁版 Commit `656c391b60c9`（全链路按此 40 位 SHA 拉取）
- 协议与署名义务：`BSD-3-Clause` — 🟢 商用友好（拆件复用须在 NOTICE / README 保留上游声明）
- 微闭包体量：状态 `COMPLETE` ｜ 级别 `MODERATE` ｜ 5 文件 / 约 1327 行 / 外部包 0 项
- API 分流统计：REST API 3 次 ｜ raw.githubusercontent.com 静态直拉 7 次（0 REST 配额）

### 1. 微闭包总评（入口：src/click/formatting.py）
- 连带外部包：（0 个第三方外部包，仅依赖语言标准库/内置 API）
- ℹ️ Python 父包说明：默认未反向展开父包 src/click/__init__.py（拆走时按需新建空 __init__.py 或加 --follow-parent-init）

### 2. 精确拷走文件清单（按 BFS 依赖层级排序）
| # | 仓内路径 | 行数 | 仓内依赖 | 外部包 |
| 1 | src/click/formatting.py | 329 | src/click/_textwrap.py, src/click/_compat.py, src/click/_base_utils.py | — |
| 2 | src/click/_textwrap.py | 102 | src/click/_compat.py | — |
| 3 | src/click/_compat.py | 590 | src/click/_winconsole.py | — |
| 4 | src/click/_base_utils.py | 14 | — | — |
| 5 | src/click/_winconsole.py | 292 | src/click/_compat.py | — |

### 3. 核心入口公开 API 速览（源码实抽，核对“是否真能干我要的活”）
- def measure_table(rows)
- def iter_rows(rows, col_count)
- def wrap_text(text, width, initial_indent, subsequent_indent, preserve_paragraphs)
- class HelpFormatter (__init__, write, indent, dedent...)
- def join_options(options)
```

> 支持 Python 根/`src` 布局、跳过 `TYPE_CHECKING` 纯类型标注导入、`__init__.py` 重导出签名回填，以及根 `tsconfig.json` `paths`、根 `package.json` `exports` 入口探测与 `#imports` 路径别名；遇 `SyntaxError` 或动态导入诚实标注 `UNKNOWN` / `PARTIAL`，绝不假报零耦合。

---

## 配套独立安全门禁：`Repo Shield`

`Repo Pick` 专注做好**“找现成 · 比轻重 · 验接口 · 算拆件”**，自身只带最小防提示词注入自保壳、绝不替代安全审计。拍板准备克隆、运行安装命令或拷码进项目时，按 `Repo Pick` 锁定的 **40 位 Commit SHA** 浅克隆至隔离目录，交给同仓配套的独立技能 **`Repo Shield`（开源仓排雷盾）** 把关：

- 独立纯标准库本地快筛（[`skills/repo-shield/SKILL.md`](skills/repo-shield/SKILL.md)）：排查提示词注入（含 `references/*.md` / `.windsurf/` / SVG / 隐形字符）、`package.json` 生命周期钩子、`setup.py` AST、`.claude/` / `.mcp.json` / `.vscode/` / `.devcontainer/` / `.husky/` / `.gitmodules` 等高危配置，支持 `--expect-sha` 核验 Commit 防漂移，并只读探测本机专业扫描器（`SkillSpector` / `agent-audit` / `agent-scan`）后输出 `APPROVE` / `CAUTION` / `REJECT` 盖章单。
- 已在 `express`、`requests`、`anthropics/skills`、`flask`、`click`、`axios` 六大名仓实战校准；内置作者自建离线对抗回归集（*非独立第三方基准*）：**69/69 PASS**（55/55 恶意样本、0/9 良性高危误报、5/5 覆盖边界校准）。

---

## 一分钟安装

本仓库产出两个**完全自包含、可独立安装、也可成对配合**的技能包：

### WorkBuddy 桌面端 / 开放平台
直接到 [Releases](https://github.com/wxwaijh/repo-pick/releases) 下载对应的独立压缩包导入（根目录直见 `SKILL.md`，零第三方依赖）：
- `repo-pick-workbuddy.zip`：**GitHub找现成工具**（找现成 / 横向比 / 验真实 API / 算拆件清单）
- `repo-shield-workbuddy.zip`：**开源仓排雷盾**（陌生仓/Skill 克隆后本地排雷与安检盖章）

### Claude Code / Codex / OpenClaw 等兼容 Agent Skills 的工具
```bash
git clone https://github.com/wxwaijh/repo-pick.git
# 按需复制其中一个或两个技能目录：
cp -r repo-pick/skills/repo-pick   ~/.claude/skills/repo-pick
cp -r repo-pick/skills/repo-shield ~/.claude/skills/repo-shield
# Codex / Agent Skills 标准目录同理：
cp -r repo-pick/skills/repo-pick   ~/.agents/skills/repo-pick
cp -r repo-pick/skills/repo-shield ~/.agents/skills/repo-shield
```

---

## 本地验真与发版校验

每次 Release 通过锁定 Commit SHA 的 GitHub Actions 自动产出两份独立 ZIP、两份 Python AST 实测零依赖的 CycloneDX 1.5 SBOM、`SHA256SUMS.txt` 与全部产物的 GitHub Artifact Attestation：

```bash
gh attestation verify repo-pick-workbuddy.zip -R wxwaijh/repo-pick \
  --signer-workflow wxwaijh/repo-pick/.github/workflows/release.yml \
  --source-ref refs/tags/v2.1.0

gh attestation verify repo-shield-workbuddy.zip -R wxwaijh/repo-pick \
  --signer-workflow wxwaijh/repo-pick/.github/workflows/release.yml \
  --source-ref refs/tags/v2.1.0
```

本地全量测试与打包自检：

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

---

## 诚实边界与开源协议

1. **`Repo Pick` 的测绘完成 ≠ 安全放行**：克隆、安装或拷码前，请按锁定的 40 位 Commit SHA 移交 `Repo Shield` 做本地排雷与人工入口复核。
2. **静态依赖与 API 抽取边界**：无法覆盖运行时动态加载、反射或重度元编程；遇语法错误或动态导入一律诚实标 `UNKNOWN` / `PARTIAL`。
3. **开源协议**：MIT（详见 [LICENSE](LICENSE)）；协作守则与迭代复盘见 [AGENTS.md](AGENTS.md) 与 [LESSONS.md](LESSONS.md)。
