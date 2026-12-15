#!/usr/bin/env python3
"""
scout_analyze.py — repo-pick v2.1.0 离线选型信号分析、清单解析、Quickstart 摘取与架构骨架分析器（纯标准库）。
"""

from __future__ import annotations

import datetime as dt
import json
import posixpath
import re
from pathlib import Path
from typing import Any

import code_coupling
import pick_guard
from github_client import COMMIT_SHA_RE
from pick_guard import (
    IGNORED_CACHE_DIRS,
    NOTABLE_CONFIG_MARKERS,
    SAFE_PATH_RE,
    SOURCE_SCRIPT_EXTS,
    VERSION,
    clean_rel_prefix,
    is_noise_non_exec_file,
    make_dynamic_fence_pair,
    neutralize_markdown_fences,
    safe_cli_arg,
    sanitize_inline_text,
    sanitize_safe_name,
    sanitize_untrusted_text,
    sanitize_url,
)

MAX_REMOTE_ENTRY_SAMPLES = 2

PERMISSIVE_LICENSES = {
    "MIT",
    "MIT-0",
    "Apache-2.0",
    "Apache-1.1",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Unlicense",
    "CC0-1.0",
    "0BSD",
    "Zlib",
    "WTFPL",
    "BSL-1.0",
    "PSF-2.0",
    "Python-2.0",
    "BlueOak-1.0.0",
    "Artistic-2.0",
    "NCSA",
    "PostgreSQL",
}
NO_ATTRIBUTION_LICENSES = {"Unlicense", "CC0-1.0", "0BSD", "MIT-0", "WTFPL"}
WEAK_COPYLEFT_LICENSES = {"MPL-2.0", "LGPL-2.1", "LGPL-3.0", "EPL-2.0", "EUPL-1.2"}
STRONG_COPYLEFT_LICENSES = {"GPL-2.0", "GPL-3.0", "AGPL-3.0"}

NON_WHEEL_NAME_PATTERNS = (
    (re.compile(r"(^|[-_/])awesome([-_]|$)", re.I), "疑似导航合集(awesome-list)"),
    (re.compile(r"\.github\.io$", re.I), "疑似个人主页/博客(.github.io)"),
    (re.compile(r"\.(me|blog|site)$", re.I), "疑似个人站点/作品集域名仓"),
)
NON_WHEEL_DESC_PATTERNS = (
    (re.compile(r"\b(personal website|my personal|portfolio|personal blog|my blog)\b", re.I), "简介显示为个人网站/博客"),
    (re.compile(r"\b(curated list|awesome list|collection of links|resources list)\b", re.I), "简介显示为链接合集而非代码轮子"),
    (re.compile(r"\b(interview questions|study notes|cheatsheet|roadmap)\b", re.I), "简介显示为学习笔记/题库"),
    (re.compile(r"(个人网站|个人博客|导航站|学习笔记|面试题|资源合集)"), "简介显示为个人站或资料合集"),
)

HEAVY_INFRA_FILES = {
    "Dockerfile": "含 Dockerfile（可能涉及容器部署）",
    "docker-compose.yml": "含 docker-compose.yml（多服务/后端编排）",
    "docker-compose.yaml": "含 docker-compose.yaml（多服务/后端编排）",
    "compose.yml": "含 compose.yml（多服务编排）",
    ".env.example": "含 .env.example（需配置环境变量）",
}
DEFAULT_MONOREPO_PARENT_DIRS = ("packages", "apps")
MONOREPO_MARKER_FILES = frozenset({"pnpm-workspace.yaml", "turbo.json", "lerna.json", "nx.json", "rush.json"})
TEST_DIR_NAMES = frozenset({"tests", "test", "__tests__", "spec", "specs"})
ENTRY_FILE_RE = re.compile(
    r"^(?:index|main|cli|app|server|mod|lib|__init__|program|demo)\.(?:py|js|mjs|cjs|ts|tsx|go|rs|cs|html|htm)$|^SKILL\.md$",
    re.I,
)
_QUICKSTART_HEADING_RE = re.compile(
    r"(?im)^#{1,4}[ \t]+(?:(?:quick[ \t]*start|usage|getting[ \t]*started|example|examples)\b|最小示例|快速开始|使用方法).*$"
)


def _find_first_fenced_block_linear(region: str, max_body_chars: int = 8000) -> tuple[str, str] | None:
    """O(n) 逐行线性扫描首个 CommonMark ``` / ~~~ 代码块，严格按连续围栏长度配对防极性反转与 ReDoS。"""
    fence_char = ""
    fence_len = 0
    lang = ""
    buf: list[str] = []
    buf_len = 0
    for raw_line in region.splitlines():
        s = raw_line.lstrip(" ")
        lead_spaces = len(raw_line) - len(s)
        if not fence_char:
            if lead_spaces <= 3 and len(s) >= 3 and s[0] in ("`", "~"):
                ch = s[0]
                run = 0
                while run < len(s) and s[run] == ch:
                    run += 1
                if run >= 3:
                    info = s[run:].strip()
                    if ch == "`" and "`" in info:
                        continue
                    fence_char = ch
                    fence_len = run
                    first_tok = info.split()[0] if info else ""
                    lang = first_tok if (len(first_tok) <= 20 and re.fullmatch(r"[A-Za-z0-9_+-]+", first_tok)) else ""
                    buf = []
                    buf_len = 0
        else:
            if lead_spaces <= 3 and s.startswith(fence_char * fence_len):
                run = 0
                while run < len(s) and s[run] == fence_char:
                    run += 1
                if not s[run:].strip():
                    body = "\n".join(buf).strip()
                    if len(body) >= 10:
                        return lang, body
                    fence_char = ""
                    fence_len = 0
                    lang = ""
                    buf = []
                    buf_len = 0
                    continue
            if buf_len < max_body_chars:
                buf.append(raw_line)
                buf_len += len(raw_line) + 1
    return None


def extract_readme_quickstart(safe_readme: str, max_chars: int = 420) -> str:
    """从已脱毒 README 中线性优先摘取 Quickstart / Usage / Example 首个短代码块（O(n) 防 ReDoS + 防围栏逃逸）。"""
    if not safe_readme.strip():
        return ""
    bounded = safe_readme[:20_000]
    hm = _QUICKSTART_HEADING_RE.search(bounded)
    hit = _find_first_fenced_block_linear(bounded[hm.end() : hm.end() + 9000]) if hm else None
    if hit is None:
        hit = _find_first_fenced_block_linear(bounded[:12_000])
    if hit is None:
        return ""
    lang, body = hit
    if len(body) > max_chars:
        body = body[:max_chars].rstrip() + "\n... (已截断)"
    body = neutralize_markdown_fences(body)
    return f"[{lang or 'code'}]\n{body}"
NPM_LIFECYCLE_HOOK_KEYS = ("preinstall", "install", "postinstall", "prepare", "prepack")
AGENT_DOC_NAMES = frozenset({"skill.md", "claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules"})


def parse_iso_utc(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def classify_license(license_obj: Any) -> tuple[str, str]:
    spdx = "NONE"
    if isinstance(license_obj, dict):
        spdx = str(license_obj.get("spdx_id") or "NONE").strip() or "NONE"
    elif isinstance(license_obj, str) and license_obj.strip():
        spdx = license_obj.strip()

    if spdx in PERMISSIVE_LICENSES:
        return spdx, "🟢 商用友好（宽松协议）"
    if spdx in WEAK_COPYLEFT_LICENSES:
        return spdx, "🟡 弱传染（改源码须开源，调用相对安全）"
    if spdx in STRONG_COPYLEFT_LICENSES:
        return spdx, "🔴 强传染（闭源商用高风险，建议仅扒骨架参考）"
    if spdx == "NOASSERTION":
        return spdx, "🟡 自定义/双协议（须人工核读 LICENSE 原文）"
    if spdx == "NONE":
        return "NONE", "🔴 未声明协议（默认全版权保留，严禁直接复制商用）"
    return spdx, "🟡 未收录协议（请人工核读 LICENSE 原文确认商用边界）"


def classify_maintenance(days_since_push: int, stars: int, archived: bool, disabled: bool) -> tuple[str, bool]:
    """返回 (中文维护态标签, 是否硬淘汰)。仅 disabled 硬淘汰；低星长期未动仓降权保留不误杀完结小库。"""
    if disabled:
        return "⛔ 已禁用(disabled)", True
    if archived:
        return "📦 已归档(只读历史仓，仅宜扒架构思路)", False
    if days_since_push <= 90:
        return f"🟢 活跃维护（{days_since_push} 天前更新）", False
    if days_since_push <= 365:
        return f"🟢 常规维护（{days_since_push} 天前更新）", False
    if stars >= 500:
        return f"🔵 成熟低变动（{days_since_push} 天前更新，高星稳定库不误杀）", False
    return f"🟡 长期未变动低星仓（{days_since_push} 天未更新，降权保留，小众完结库可复核）", False


def detect_non_wheel_signals(repo: dict[str, Any]) -> list[str]:
    signals: list[str] = []
    name = str(repo.get("name") or "")
    desc = str(repo.get("description") or "")
    topics = {str(t).lower() for t in (repo.get("topics") or [])}

    for pat, label in NON_WHEEL_NAME_PATTERNS:
        if pat.search(name):
            signals.append(label)
    for pat, label in NON_WHEEL_DESC_PATTERNS:
        if pat.search(desc):
            signals.append(label)
    if topics & {"awesome", "awesome-list", "portfolio", "personal-website", "blog"}:
        signals.append("Topic 指向合集/个人站")

    seen: set[str] = set()
    return [s for s in signals if not (s in seen or seen.add(s))]


def evaluate_search_repo(repo: dict[str, Any], now_utc: dt.datetime, matched_queries: list[str]) -> dict[str, Any]:
    archived = bool(repo.get("archived", False))
    disabled = bool(repo.get("disabled", False))
    pushed_at = parse_iso_utc(repo.get("pushed_at") or repo.get("updated_at"))
    days_since_push = (now_utc - pushed_at).days if pushed_at else 9999

    stars = int(repo.get("stargazers_count") or 0)
    forks = int(repo.get("forks_count") or 0)
    open_issues = int(repo.get("open_issues_count") or 0)
    size_kb = int(repo.get("size") or 0)

    spdx, license_note = classify_license(repo.get("license"))
    maint_tag, hard_reject = classify_maintenance(days_since_push, stars, archived, disabled)
    non_wheel_signals = detect_non_wheel_signals(repo)

    alerts: list[str] = []
    format_notes: list[str] = []
    if spdx not in PERMISSIVE_LICENSES and spdx not in WEAK_COPYLEFT_LICENSES and spdx not in STRONG_COPYLEFT_LICENSES and spdx not in {"NOASSERTION", "NONE"}:
        spdx = sanitize_safe_name(spdx, "search.license", alerts, format_notes=format_notes)
    safe_full_name = sanitize_safe_name(str(repo.get("full_name") or ""), "search.full_name", alerts, format_notes=format_notes)
    safe_html_url = sanitize_url(str(repo.get("html_url") or ""), "search.html_url", alerts, require_github=True, format_notes=format_notes)
    safe_desc = sanitize_inline_text(str(repo.get("description") or "").strip(), "search.description", alerts, max_len=300)
    safe_lang = sanitize_safe_name(str(repo.get("language") or "未知"), "search.language", alerts, allow_language=True, format_notes=format_notes) or "未知"
    safe_topics = [sanitize_safe_name(str(t), "search.topic", alerts, format_notes=format_notes) for t in list(repo.get("topics") or [])[:8]]
    if alerts:
        non_wheel_signals.append("🚨 简介或元数据命中疑似提示词注入/异常字符，已自保脱毒！")

    is_stale_low_star = (not archived) and (not disabled) and days_since_push > 365 and stars < 500
    if alerts:
        tier = 3
    elif hard_reject or is_stale_low_star:
        tier = 2
    elif non_wheel_signals or archived or spdx in STRONG_COPYLEFT_LICENSES or spdx == "NONE":
        tier = 1
    else:
        tier = 0

    return {
        "full_name": safe_full_name,
        "html_url": safe_html_url,
        "description": safe_desc or "（仓库未填写简介）",
        "language": safe_lang,
        "stars": stars,
        "forks": forks,
        "open_issues": open_issues,
        "size_kb": size_kb,
        "has_alerts": bool(alerts),
        "days_since_push": days_since_push,
        "maintenance_tag": maint_tag,
        "license": spdx,
        "license_note": license_note,
        "archived": archived,
        "non_wheel_signals": non_wheel_signals,
        "topics": safe_topics,
        "matched_queries": matched_queries,
        "tier": tier,
        "hard_reject": hard_reject,
    }


def _classify_workspace_patterns(patterns: list[str]) -> tuple[list[str], list[str], list[str]]:
    parents: list[str] = []
    direct_pkgs: list[str] = []
    unsupported: list[str] = []
    for raw in patterns:
        pat = raw.strip().strip("\"'")
        if not pat or pat.startswith("!"):
            continue
        clean = clean_rel_prefix(pat).rstrip("/")
        if not clean:
            continue
        parts = clean.split("/")
        if any(p == ".." for p in parts):
            unsupported.append(f"workspace({pat})")
            continue
        if len(parts) == 1:
            if "*" in parts[0] or not SAFE_PATH_RE.fullmatch(parts[0]):
                unsupported.append(f"workspace({pat})")
            elif parts[0] not in direct_pkgs:
                direct_pkgs.append(parts[0])
        elif len(parts) == 2 and parts[1] == "*" and "*" not in parts[0] and SAFE_PATH_RE.fullmatch(parts[0]):
            if parts[0] not in parents:
                parents.append(parts[0])
        elif all("*" not in p and SAFE_PATH_RE.fullmatch(p) for p in parts) and len(parts) <= 3:
            # 支持精确声明的多级子包路径（如 packages/core、apps/web）
            if clean not in direct_pkgs:
                direct_pkgs.append(clean)
        else:
            unsupported.append(f"workspace({pat})")
    return parents, direct_pkgs, unsupported


def _extract_workspace_entries_from_pkg(pkg_text: str) -> tuple[list[str], list[str], list[str]]:
    try:
        pkg = json.loads(pkg_text.lstrip("\ufeff"))
    except Exception:
        return [], [], []
    if not isinstance(pkg, dict):
        return [], [], []
    ws = pkg.get("workspaces")
    patterns: list[str] = []
    if isinstance(ws, list):
        patterns = [str(x) for x in ws if isinstance(x, str)]
    elif isinstance(ws, dict) and isinstance(ws.get("packages"), list):
        patterns = [str(x) for x in ws["packages"] if isinstance(x, str)]
    return _classify_workspace_patterns(patterns)


def _extract_workspace_entries_from_pnpm(yaml_text: str) -> tuple[list[str], list[str], list[str]]:
    patterns: list[str] = []
    in_packages = False
    for line in yaml_text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            in_packages = bool(re.match(r"^packages\s*:", line))
            continue
        if in_packages:
            m = re.match(r"^\s*-\s*[\"']?([^\"'#\r\n]+?)[\"']?\s*$", line)
            if m:
                patterns.append(m.group(1).strip())
    return _classify_workspace_patterns(patterns)


def _extract_toml_string_array(section_body: str, key: str) -> list[str]:
    """引号感知的括号平衡 TOML 字符串数组解析器（兼容 Python 3.10-3.13，支持 'uvicorn[standard]>=0.29' 嵌套方括号）。"""
    m = re.search(rf"(?m)^\s*{re.escape(key)}\s*=\s*\[", section_body)
    if not m:
        return []
    i = m.end()
    n = len(section_body)
    depth = 1
    in_quote = ""
    escaped = False
    buf: list[str] = []
    while i < n and depth > 0:
        ch = section_body[i]
        if in_quote:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\" and in_quote == '"':
                escaped = True
            elif ch == in_quote:
                in_quote = ""
        else:
            if ch == "#":
                while i < n and section_body[i] not in "\r\n":
                    i += 1
                continue
            if ch in ('"', "'"):
                in_quote = ch
                buf.append(ch)
            elif ch == "[":
                depth += 1
                buf.append(ch)
            elif ch == "]":
                depth -= 1
                if depth > 0:
                    buf.append(ch)
            else:
                buf.append(ch)
        i += 1
    inner = "".join(buf)
    items: list[str] = []
    for sm in re.finditer(r'["\']\s*([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?(?:[^"\']*)?["\']', inner):
        pkg = sm.group(1)
        if pkg and pkg not in items:
            items.append(pkg)
    return items


def parse_manifest_summary(filename: str, text: str) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "file": filename,
        "runtime": "未知",
        "deps": [],
        "dev_deps_count": 0,
        "lifecycle_hooks": [],
        "signals": [],
    }
    base_low = Path(filename).name.lower()
    fn_posix = filename.replace("\\", "/").lower()

    if base_low == "package.json":
        summary["runtime"] = "Node / Web (JavaScript/TypeScript)"
        try:
            pkg = json.loads(text.lstrip("\ufeff"))
            if not isinstance(pkg, dict):
                raise ValueError("not a dict")
            deps = [str(k) for k in (pkg.get("dependencies") or {}).keys()]
            dev_deps = [str(k) for k in (pkg.get("devDependencies") or {}).keys()]
            scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
            hooks = [k for k in NPM_LIFECYCLE_HOOK_KEYS if k in scripts]
            summary["deps"] = deps
            summary["dev_deps_count"] = len(dev_deps)
            summary["lifecycle_hooks"] = hooks
            all_names = {d.lower() for d in deps + dev_deps}
            if not deps:
                summary["signals"].append("🟢 零运行时 npm 依赖（极易直接拆件/嵌入）")
            elif len(deps) <= 5:
                summary["signals"].append(f"🟢 轻量依赖（仅 {len(deps)} 个运行时依赖）")
            elif len(deps) >= 20:
                summary["signals"].append(f"🟡 重依赖生态（{len(deps)} 个运行时依赖，整包引入成本较高）")
            if all_names & {"prisma", "mongoose", "pg", "mysql2", "sequelize", "typeorm", "redis", "ioredis"}:
                summary["signals"].append("🟡 含服务端数据库/缓存依赖（非纯前端）")
            if all_names & {"openai", "@anthropic-ai/sdk", "@google/genai", "langchain"}:
                summary["signals"].append("🟡 依赖外部大模型 API Key")
            if all_names & {"next", "nuxt", "express", "fastify", "nestjs"}:
                summary["signals"].append("ℹ️ 全栈/框架型应用结构")
        except Exception:
            summary["signals"].append("package.json 解析失败，需人工查看")
    elif base_low == "pyproject.toml":
        summary["runtime"] = "Python"
        # 剥离多行三引号字符串正文，避免 description 里的行首 `[` 提前截断 [project] 段
        toml_clean = re.sub(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'', '""', text)
        proj_sec = re.search(r"(?ms)^\[project\]\s*$(.*?)(?=^\[|\Z)", toml_clean)
        sec_body = proj_sec.group(1) if proj_sec else ""
        deps = _extract_toml_string_array(sec_body, "dependencies") if sec_body else []
        if not deps:
            poetry_sec = re.search(r"(?ms)^\[tool\.poetry\.dependencies\]\s*$(.*?)(?=^\[|\Z)", toml_clean)
            if poetry_sec:
                for pm in re.finditer(r"^\s*([A-Za-z0-9_.-]+)\s*=", poetry_sec.group(1), re.M):
                    pk = pm.group(1)
                    if pk.lower() != "python" and pk not in deps:
                        deps.append(pk)
        summary["deps"] = deps[:30]
        if not deps:
            summary["signals"].append("🟢 未声明第三方 Python 依赖（极轻量）")
        elif len(deps) <= 6:
            summary["signals"].append(f"🟢 轻量 Python 依赖（{len(deps)} 项）")
        else:
            summary["signals"].append(f"🟡 中重度 Python 依赖（{len(deps)} 项）")
    elif base_low == "composer.json":
        summary["runtime"] = "PHP (Composer)"
        try:
            comp = json.loads(text.lstrip("\ufeff"))
            if isinstance(comp, dict) and isinstance(comp.get("require"), dict):
                deps = [str(k) for k in comp["require"].keys() if str(k).lower() != "php" and not str(k).lower().startswith("ext-")]
                summary["deps"] = deps[:30]
                summary["signals"].append(f"ℹ️ PHP Composer 依赖 {len(deps)} 项")
        except Exception:
            summary["signals"].append("composer.json 解析失败，需人工查看")
    elif base_low == "setup.py":
        summary["runtime"] = "Python (setup.py)"
        req_block = re.search(r"install_requires\s*=\s*\[([\s\S]*?)\]", text)
        deps = re.findall(r'["\']\s*([A-Za-z0-9_.-]+)', req_block.group(1)) if req_block else []
        summary["deps"] = deps[:30]
        summary["signals"].append(f"ℹ️ 含 setup.py 构建脚本（解析到 {len(deps)} 项 install_requires，安装前交 repo-shield 审 AST）")
    elif base_low == "setup.cfg":
        summary["runtime"] = "Python (setup.cfg)"
        summary["signals"].append("ℹ️ Python setup.cfg 构建配置")
    elif base_low in {"makefile", "gnumakefile", "justfile"}:
        summary["runtime"] = "Make / Just Build"
        targets = re.findall(r"^([A-Za-z0-9_.-]+)\s*:", text, re.M)
        summary["deps"] = targets[:15]
        summary["signals"].append(f"ℹ️ 含 {Path(filename).name} 构建脚本（顶层目标 {len(targets)} 个，运行前交 repo-shield 审查）")
    elif base_low == "requirements.txt":
        summary["runtime"] = "Python"
        deps = []
        for line in text.splitlines():
            clean = line.split("#", 1)[0].strip()
            if clean and not clean.startswith("-"):
                pkg = re.split(r"[<>=!~;\[]", clean, maxsplit=1)[0].strip()
                if pkg:
                    deps.append(pkg)
        summary["deps"] = deps[:30]
        summary["signals"].append(f"🟢 轻量 Python 依赖（{len(deps)} 项）" if len(deps) <= 5 else f"🟡 Python 依赖 {len(deps)} 项")
    elif base_low == "go.mod":
        summary["runtime"] = "Go"
        deps = re.findall(r"^\s+([a-z0-9.-]+/[A-Za-z0-9_./-]+)\s+v", text, re.M)
        summary["deps"] = deps[:25]
        summary["signals"].append(f"ℹ️ Go 模块，直接/间接依赖条目 {len(deps)} 项")
    elif base_low == "cargo.toml":
        summary["runtime"] = "Rust"
        dep_block = re.search(r"\[dependencies\]([\s\S]*?)(\n\[|\Z)", text)
        deps = re.findall(r"^([A-Za-z0-9_-]+)\s*=", dep_block.group(1), re.M) if dep_block else []
        summary["deps"] = deps[:25]
        summary["signals"].append(f"ℹ️ Rust Crate，核心依赖 {len(deps)} 项")
    elif base_low in {"tsconfig.json", "jsconfig.json"}:
        summary["runtime"] = "TS/JS Path Alias Config"
        summary["signals"].append(f"ℹ️ 已读取 `{Path(filename).name}` 路径别名配置，辅助全仓模块闭环解析")
    elif base_low == "skill.md":
        summary["runtime"] = "Agent Skill (SKILL.md)"
        summary["signals"].append("🟢 原生 Agent Skill 仓库，可直接研究其工作流与脚本结构")
    elif base_low == "pnpm-workspace.yaml":
        summary["runtime"] = "pnpm Workspace Config"
        summary["signals"].append("ℹ️ pnpm Monorepo 工作区定义文件")
    elif fn_posix.endswith((".claude/settings.json", ".claude/settings.local.json")):
        summary["runtime"] = "Claude Code Config"
    elif base_low in {".mcp.json", "mcp.json"}:
        summary["runtime"] = "MCP Server Config"
    elif Path(filename).suffix.lower() in SOURCE_SCRIPT_EXTS:
        summary["runtime"] = f"Source Sample ({Path(filename).suffix.lower()})"
    return summary


def detect_readme_signals(readme_text: str) -> tuple[list[str], str]:
    signals: list[str] = []
    if re.search(r"\b(OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|API_KEY)\b", readme_text):
        signals.append("🟡 README 提及需配置外部 API Key")
    if re.search(r"\bdocker\s+compose\b|\bdocker\s+run\b", readme_text, re.I):
        signals.append("🟡 README 提及 Docker 运行方式")
    if re.search(r"\bno dependencies\b|\bzero[- ]dependenc|\bsingle[- ]file\b|零依赖|单文件", readme_text, re.I):
        signals.append("🟢 README 强调零依赖 / 单文件轻量设计")

    cleaned_lines: list[str] = []
    for line in readme_text.splitlines():
        s = line.strip()
        if s.startswith("[![") or "img.shields.io" in s.lower() or (s.startswith("<img ") and "shield" in s.lower()):
            continue
        cleaned_lines.append(line)
    excerpt = "\n".join(cleaned_lines).strip()
    excerpt = re.sub(r"\n{3,}", "\n\n", excerpt)
    excerpt = neutralize_markdown_fences(pick_guard.escape_untrusted_fence_markers(excerpt))
    if len(excerpt) > 1200:
        excerpt = excerpt[:1200].rstrip() + "\n...[已截断，完整说明请查看仓库 README]"
    return signals, excerpt


def _estimate_unscanned_code_from_trees(
    root_entries: list[dict[str, Any]],
    sub_trees: dict[str, list[dict[str, Any]]],
    manifest_texts: dict[str, str],
) -> int:
    fetched_low = {k.replace("\\", "/").lower() for k in manifest_texts}
    unscanned = 0
    for e in root_entries:
        if e.get("type") != "file":
            continue
        nm = str(e.get("name") or "")
        if Path(nm).suffix.lower() in SOURCE_SCRIPT_EXTS and not is_noise_non_exec_file(nm) and nm.lower() not in fetched_low:
            unscanned += 1
    for dname, children in sub_trees.items():
        if dname in IGNORED_CACHE_DIRS:
            continue
        for c in children:
            if c.get("type") != "file":
                continue
            rel = f"{dname}/{c.get('name', '')}"
            if Path(rel).suffix.lower() in SOURCE_SCRIPT_EXTS and not is_noise_non_exec_file(rel) and rel.lower() not in fetched_low:
                unscanned += 1
    return unscanned


def _sanitize_closure_payload(
    closure: dict[str, Any] | None,
    alerts: list[str],
    format_notes: list[str],
) -> dict[str, Any] | None:
    if not closure or not isinstance(closure, dict):
        return None
    safe_files: list[dict[str, Any]] = []
    for cf in closure.get("closure_files") or []:
        safe_files.append(
            {
                "path": sanitize_safe_name(str(cf.get("path") or ""), "closure.file", alerts, format_notes=format_notes),
                "lines": int(cf.get("lines") or 0),
                "internal_deps": [
                    sanitize_safe_name(str(x), "closure.internal_dep", alerts, format_notes=format_notes)
                    for x in (cf.get("internal_deps") or [])
                ],
                "external_deps": [
                    sanitize_safe_name(str(x), "closure.external_dep", alerts, allow_import_spec=True, format_notes=format_notes)
                    for x in (cf.get("external_deps") or [])
                ],
            }
        )
    safe_api_surface: list[dict[str, str]] = []
    for api_item in (closure.get("entry_api_surface") or [])[:16]:
        if not isinstance(api_item, dict):
            continue
        raw_sig = str(api_item.get("signature") or "").strip()
        if not raw_sig:
            continue
        safe_sig = sanitize_inline_text(raw_sig, "closure.api_signature", alerts, max_len=120)
        raw_doc = str(api_item.get("doc") or "").strip()
        safe_doc = sanitize_inline_text(raw_doc, "closure.api_doc", alerts, max_len=120) if raw_doc else ""
        safe_kind = re.sub(r"[^a-z_]", "", str(api_item.get("kind") or "export").lower())[:16] or "export"
        safe_name = sanitize_inline_text(str(api_item.get("name") or ""), "closure.api_name", alerts, max_len=80)
        safe_api_surface.append({"kind": safe_kind, "name": safe_name, "signature": safe_sig, "doc": safe_doc})

    return {
        "entry": sanitize_safe_name(str(closure.get("entry") or ""), "closure.entry", alerts, format_notes=format_notes),
        "status": str(closure.get("status") or "UNKNOWN"),
        "heuristic_level": str(closure.get("heuristic_level") or "UNKNOWN"),
        "heuristic_label": sanitize_inline_text(str(closure.get("heuristic_label") or ""), "closure.label", alerts, max_len=240),
        "total_files": int(closure.get("total_files") or len(safe_files)),
        "total_lines": int(closure.get("total_lines") or sum(f["lines"] for f in safe_files)),
        "closure_files": safe_files,
        "external_deps": [
            sanitize_safe_name(str(x), "closure.ext", alerts, allow_import_spec=True, format_notes=format_notes)
            for x in (closure.get("external_deps") or [])
        ],
        "unresolved_internal": [
            sanitize_safe_name(str(x), "closure.unresolved", alerts, allow_import_spec=True, format_notes=format_notes)
            for x in (closure.get("unresolved_internal") or [])
        ],
        "unfetched_internal": [
            sanitize_safe_name(str(x), "closure.unfetched", alerts, format_notes=format_notes)
            for x in (closure.get("unfetched_internal") or [])
        ],
        "parent_init_notes": [
            sanitize_safe_name(str(x), "closure.parent_init", alerts, format_notes=format_notes)
            for x in (closure.get("parent_init_notes") or [])
        ],
        "has_dynamic_import": bool(closure.get("has_dynamic_import", False)),
        "truncated": bool(closure.get("truncated", False)),
        "entry_api_surface": safe_api_surface,
    }


def _sanitize_gap_item(raw: Any, field_name: str, alerts: list[str], format_notes: list[str]) -> str:
    """清洗覆盖缺口条目：命中劫持/换行/围栏立即记入 guard_alerts 并屏蔽原值，防止借 workspaces/路径逃逸围栏。"""
    s = str(raw or "")
    if not s:
        return ""
    local_alerts: list[str] = []
    cleaned = sanitize_untrusted_text(s, field_name, local_alerts)
    alerts.extend(local_alerts)
    has_bad = (
        "\n" in s
        or "\r" in s
        or "\x00" in s
        or "```" in s
        or "~~~" in s
        or bool(
            pick_guard.UNTRUSTED_FENCE_MARKER_RE.search(
                pick_guard.unicodedata.normalize("NFKC", s).translate(pick_guard._CONFUSABLES_TRANS)
            )
        )
    )
    if local_alerts or has_bad:
        alerts.append(f"🟠 覆盖缺口/工作区字段 `{field_name}` 含异常换行、伪造围栏或注入特征，已强制屏蔽！")
        return "<可疑缺口项已屏蔽>"
    out = re.sub(r"[\r\n\t]+", " ", cleaned).replace("`", "'").replace("|", "/").strip()[:120]
    if out != s:
        format_notes.append(f"缺口字段 `{field_name}` 已做安全截断/转义")
    return out


def analyze_inspection_payload(
    repo_meta: dict[str, Any],
    root_entries: list[dict[str, Any]],
    sub_trees: dict[str, list[dict[str, Any]]],
    manifest_texts: dict[str, str],
    readme_text: str,
    now_utc: dt.datetime,
    *,
    latest_release: dict[str, Any] | None = None,
    head_commit: dict[str, Any] | None = None,
    fetch_stats: dict[str, int] | None = None,
    unfetched_artifacts: list[str] | None = None,
    truncated_artifacts: list[str] | None = None,
    skipped_artifacts: list[str] | None = None,
    monorepo_parents: list[str] | None = None,
    pin_locked: bool | None = None,
    remote_unscanned_code_count: int | None = None,
    entry_coupling: list[dict[str, Any]] | None = None,
    entry_closure: dict[str, Any] | None = None,
    all_blob_paths: list[str] | None = None,
    release_check_skipped_reason: str = "",
) -> dict[str, Any]:
    """纯离线确定性找现成工具与微闭包拆件分析器 (v2.1.0)。"""
    guard_alerts: list[str] = []
    format_notes: list[str] = []
    config_clues: list[str] = []

    # 优先对 description、README 及仓内 Agent 文档做自保脱毒与注入拦截（绝不因后续源码解析异常而被跳过！）
    safe_desc = sanitize_inline_text(str(repo_meta.get("description") or "").strip(), "repo.description", guard_alerts, max_len=360)
    safe_desc = safe_desc or "（仓库未填写简介）"
    safe_readme = sanitize_untrusted_text(readme_text, "README", guard_alerts)
    for fn, content in manifest_texts.items():
        if Path(fn).name.lower() in AGENT_DOC_NAMES:
            sanitize_untrusted_text(content, "agent_doc.content", guard_alerts)

    pushed_at = parse_iso_utc(repo_meta.get("pushed_at") or repo_meta.get("updated_at"))
    days_since_push = (now_utc - pushed_at).days if pushed_at else 9999
    stars = int(repo_meta.get("stargazers_count") or 0)
    archived = bool(repo_meta.get("archived", False))
    disabled = bool(repo_meta.get("disabled", False))

    spdx, license_note = classify_license(repo_meta.get("license"))
    if spdx not in PERMISSIVE_LICENSES and spdx not in WEAK_COPYLEFT_LICENSES and spdx not in STRONG_COPYLEFT_LICENSES and spdx not in {"NOASSERTION", "NONE"}:
        spdx = sanitize_safe_name(spdx, "repo.license", guard_alerts, format_notes=format_notes)
    maint_tag, _ = classify_maintenance(days_since_push, stars, archived, disabled)
    non_wheel_signals = detect_non_wheel_signals(repo_meta)

    # 1. 客观配置与形态线索（不越界做深度安全规则引擎，留给第 2 棒 repo-shield）
    submodules_found: list[str] = []
    for e in root_entries:
        if e.get("type") == "submodule":
            submodules_found.append(
                sanitize_safe_name(str(e.get("name") or "submodule"), "submodule.name", guard_alerts, format_notes=format_notes)
            )
    for dname, children in sub_trees.items():
        safe_dn = sanitize_safe_name(dname, "submodule.dir", guard_alerts, format_notes=format_notes)
        for c in children:
            if c.get("type") == "submodule":
                safe_cn = sanitize_safe_name(str(c.get("name") or "submodule"), "submodule.name", guard_alerts, format_notes=format_notes)
                submodules_found.append(f"{safe_dn}/{safe_cn}")
    if submodules_found:
        config_clues.append(
            f"含 {len(submodules_found)} 个 Git Submodule 外部子模块（{', '.join(submodules_found[:4])}），须在克隆后交 repo-shield 单独审查"
        )

    eff_unfetched = [
        _sanitize_gap_item(x, "unfetched_artifact", guard_alerts, format_notes) for x in (unfetched_artifacts or [])
    ]
    if len(root_entries) >= 1000 and "root_entries(>=1000 truncated)" not in eff_unfetched:
        eff_unfetched.append("root_entries(>=1000 truncated)")
    for dname, children in sub_trees.items():
        if len(children) >= 1000:
            tag = f"{sanitize_safe_name(dname, 'sub_tree.dir', guard_alerts, format_notes=format_notes)}/(>=1000 truncated)"
            if tag not in eff_unfetched:
                eff_unfetched.append(tag)

    root_names_raw = [str(e.get("name") or "") for e in root_entries]
    by_lower: dict[str, list[str]] = {}
    for rn in root_names_raw:
        if rn:
            by_lower.setdefault(rn.lower(), []).append(rn)
    for origs in by_lower.values():
        if len(origs) >= 2:
            safe_pair = ", ".join(
                sanitize_safe_name(x, "root.case_collision", guard_alerts, format_notes=format_notes) for x in origs[:4]
            )
            config_clues.append(f"根目录存在仅大小写不同的重名项（{safe_pair}），在 Windows/macOS 检出会互相覆盖，克隆前须核查")

    root_names_lower = {n.lower() for n in root_names_raw}
    root_dir_names = {str(e.get("name") or "") for e in root_entries if e.get("type") == "dir"}
    for marker_low, clue_text in NOTABLE_CONFIG_MARKERS.items():
        if marker_low in root_names_lower and clue_text not in config_clues:
            config_clues.append(clue_text)

    root_tree = [
        {
            "name": sanitize_safe_name(str(e.get("name") or ""), "root_tree.name", guard_alerts, format_notes=format_notes),
            "type": str(e.get("type") or "file"),
            "size": int(e.get("size") or 0),
        }
        for e in sorted(root_entries, key=lambda x: (0 if x.get("type") == "dir" else 1, str(x.get("name") or "").lower()))
    ]

    safe_sub_trees: dict[str, list[dict[str, Any]]] = {}
    for dname, children in sub_trees.items():
        safe_d = sanitize_safe_name(dname, "sub_tree.dir", guard_alerts, format_notes=format_notes)
        safe_sub_trees[safe_d] = [
            {
                "name": sanitize_safe_name(str(x.get("name") or ""), "sub_tree.entry", guard_alerts, format_notes=format_notes),
                "type": str(x.get("type") or "file"),
                "size": int(x.get("size") or 0),
            }
            for x in sorted(children, key=lambda x: (0 if x.get("type") == "dir" else 1, str(x.get("name") or "").lower()))[:25]
        ]

    # 2. Monorepo / Workspace 探测
    ws_parents: set[str] = set(DEFAULT_MONOREPO_PARENT_DIRS)
    ws_direct: set[str] = set()
    ws_unsupported: list[str] = []
    if monorepo_parents:
        ws_parents.update(monorepo_parents)
    if "package.json" in manifest_texts:
        p1, d1, u1 = _extract_workspace_entries_from_pkg(manifest_texts["package.json"])
        ws_parents.update(p1)
        ws_direct.update(d1)
        ws_unsupported.extend(u1)
    if "pnpm-workspace.yaml" in manifest_texts:
        p2, d2, u2 = _extract_workspace_entries_from_pnpm(manifest_texts["pnpm-workspace.yaml"])
        ws_parents.update(p2)
        ws_direct.update(d2)
        ws_unsupported.extend(u2)

    nested_subpkg_keys = [
        k
        for k in manifest_texts
        if "/" in k
        and (
            (k.split("/", 1)[0] in ws_parents and len(k.split("/")) >= 3)
            or (posixpath.dirname(k) in ws_direct)
        )
    ]
    has_pkg_workspaces = bool("package.json" in manifest_texts and any(_extract_workspace_entries_from_pkg(manifest_texts["package.json"])))
    has_monorepo_marker = bool(root_names_lower & MONOREPO_MARKER_FILES) or has_pkg_workspaces
    has_multi_subdir_parent = any(
        d in ws_parents and sum(1 for c in sub_trees.get(d, []) if c.get("type") == "dir") >= 2
        for d in sub_trees
    )
    is_monorepo = has_monorepo_marker or len(nested_subpkg_keys) > 0 or has_multi_subdir_parent
    has_tests = bool(root_names_lower & TEST_DIR_NAMES)
    has_ci = ".github" in root_dir_names

    # 3. 候选入口与离线兜底耦合/微闭包分析
    entry_candidates: list[str] = []
    root_code_files: list[str] = []
    for entry in root_tree:
        if entry["type"] != "file" or entry["name"] == "<可疑名称已屏蔽>":
            continue
        nm = entry["name"]
        if ENTRY_FILE_RE.match(nm):
            entry_candidates.append(nm)
        elif Path(nm).suffix.lower() in {".js", ".mjs", ".ts", ".py", ".go", ".rs", ".cs", ".html", ".htm"} and not nm.endswith(".d.ts"):
            root_code_files.append(nm)
    if not entry_candidates and 1 <= len(root_code_files) <= 2:
        entry_candidates.extend(root_code_files)
    for safe_d, children in safe_sub_trees.items():
        if safe_d.startswith(".") or safe_d == "<可疑名称已屏蔽>":
            continue
        for child in children:
            if child["type"] == "file" and child["name"] != "<可疑名称已屏蔽>":
                if ENTRY_FILE_RE.match(child["name"]):
                    cand = f"{safe_d}/{child['name']}"
                    if cand not in entry_candidates:
                        entry_candidates.append(cand)

    repo_index = code_coupling.build_repo_module_index(
        all_blob_paths or list(manifest_texts.keys()),
        tsconfig_text=manifest_texts.get("tsconfig.json") or manifest_texts.get("jsconfig.json") or "",
        package_json_text=manifest_texts.get("package.json") or "",
    )

    eff_coupling = [dict(c) for c in (entry_coupling or [])]
    if not eff_coupling:
        sample_code_map = {
            ec: manifest_texts[ec]
            for ec in entry_candidates[:MAX_REMOTE_ENTRY_SAMPLES]
            if ec in manifest_texts and Path(ec).suffix.lower() in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
        }
        if sample_code_map:
            eff_coupling = code_coupling.analyze_entry_files_coupling(sample_code_map, repo_index=repo_index)

    eff_closure = entry_closure
    if eff_closure is None and eff_coupling:
        primary_file = str(eff_coupling[0].get("file") or "")
        if primary_file and primary_file in manifest_texts:
            eff_closure = code_coupling.trace_minimal_closure(
                primary_file,
                lambda p: manifest_texts.get(p),
                repo_index,
                initial_code_map=manifest_texts,
                max_files=12,
            )

    # 围栏外渲染字段统一白名单脱毒（区分真实注入与非常规字符格式提示）
    for cp in eff_coupling:
        cp["file"] = sanitize_safe_name(str(cp.get("file") or ""), "entry_coupling.file", guard_alerts, format_notes=format_notes)
        cp["external_imports"] = [
            sanitize_safe_name(str(x), "entry_coupling.ext", guard_alerts, allow_import_spec=True, format_notes=format_notes)
            for x in (cp.get("external_imports") or [])
        ]
        cp["internal_relative_imports"] = [
            sanitize_safe_name(str(x), "entry_coupling.int", guard_alerts, allow_import_spec=True, format_notes=format_notes)
            for x in (cp.get("internal_relative_imports") or [])
        ]

    safe_closure = _sanitize_closure_payload(eff_closure, guard_alerts, format_notes)
    if safe_closure and safe_closure["entry"] and safe_closure["entry"] != "<可疑名称已屏蔽>" and safe_closure["entry"] not in entry_candidates:
        entry_candidates.insert(0, safe_closure["entry"])

    rel_tag_raw = str((latest_release or {}).get("tag_name") or "").strip()
    rel_tag = sanitize_safe_name(rel_tag_raw, "release.tag_name", guard_alerts, format_notes=format_notes) if rel_tag_raw else ""
    rel_pub = str((latest_release or {}).get("published_at") or "").strip()
    rel_tag_sha = str((latest_release or {}).get("tag_sha") or "").strip()

    safe_full_name = sanitize_safe_name(str(repo_meta.get("full_name") or ""), "repo.full_name", guard_alerts, format_notes=format_notes)
    safe_html_url = sanitize_url(str(repo_meta.get("html_url") or ""), "repo.html_url", guard_alerts, require_github=True, format_notes=format_notes)
    safe_homepage = sanitize_url(str(repo_meta.get("homepage") or ""), "repo.homepage", guard_alerts, require_github=False, format_notes=format_notes)
    safe_language = sanitize_safe_name(
        str(repo_meta.get("language") or "未知"), "repo.language", guard_alerts, allow_language=True, format_notes=format_notes
    ) or "未知"
    safe_branch = sanitize_safe_name(
        str(repo_meta.get("default_branch") or "main"), "repo.default_branch", guard_alerts, format_notes=format_notes
    ) or "main"

    # 5. 解析依赖清单与客观配置线索
    manifests: list[dict[str, Any]] = []
    total_runtime_deps = 0
    for fn, content in manifest_texts.items():
        m_sum = parse_manifest_summary(fn, content)
        safe_fn = sanitize_safe_name(fn, "manifest.file", guard_alerts, format_notes=format_notes)
        m_sum["file"] = safe_fn
        m_sum["deps"] = [
            sanitize_safe_name(d, "manifest.dep", guard_alerts, allow_import_spec=True, format_notes=format_notes)
            for d in m_sum["deps"]
        ]
        if m_sum["lifecycle_hooks"]:
            hooks_str = ", ".join(m_sum["lifecycle_hooks"])
            clue = f"`{safe_fn}` 含 npm 生命周期脚本（`{hooks_str}`），运行 npm install 前请交 repo-shield 审查"
            if clue not in config_clues:
                config_clues.append(clue)
        if Path(fn).name.lower() == "setup.py":
            clue = f"`{safe_fn}` 为 Python 构建脚本，安装前请交 repo-shield 做 AST 钩子审计"
            if clue not in config_clues:
                config_clues.append(clue)
        if Path(fn).name.lower() in {"package.json", "pyproject.toml", "setup.py", "requirements.txt", "go.mod", "cargo.toml", "composer.json"} and "/" not in fn:
            total_runtime_deps = max(total_runtime_deps, len(m_sum["deps"]))
        manifests.append(m_sum)

    infra_signals: list[str] = []
    for fname in root_names_raw:
        if fname in HEAVY_INFRA_FILES:
            infra_signals.append(HEAVY_INFRA_FILES[fname])
    if is_monorepo:
        infra_signals.append(f"📦 检测到 Monorepo 多包结构（已透视 {len(nested_subpkg_keys)} 份子包清单）")
    if has_tests:
        infra_signals.append("🟢 顶层包含自动化测试目录（tests/test）")
    if has_ci:
        infra_signals.append("🟢 包含 .github 配置目录（疑似配置了 CI/自动化工作流）")
    if safe_closure:
        infra_signals.append(f"🧩 入口 `{safe_closure['entry']}` 最小可剥离微闭包：{safe_closure['heuristic_label']}")
    else:
        for cp in eff_coupling:
            infra_signals.append(f"🧩 入口 `{cp['file']}` 单文件可拆性：{cp['extractability_label']}")

    readme_signals, readme_excerpt = detect_readme_signals(safe_readme)
    quickstart_snippet = extract_readme_quickstart(safe_readme)
    all_signals: list[str] = []
    for s in non_wheel_signals + infra_signals + readme_signals:
        if s not in all_signals:
            all_signals.append(s)
    for m in manifests:
        for s in m["signals"]:
            if s not in all_signals:
                all_signals.append(s)

    # 6. 版本锁死与覆盖完整性状态
    head_sha = str((head_commit or {}).get("sha") or "").strip()
    head_date = str((head_commit or {}).get("date") or "").strip()
    effective_pin_locked = bool(COMMIT_SHA_RE.fullmatch(head_sha)) if pin_locked is None else bool(pin_locked)

    eff_truncated = [
        _sanitize_gap_item(x, "truncated_artifact", guard_alerts, format_notes) for x in (truncated_artifacts or [])
    ]
    eff_skipped = [
        _sanitize_gap_item(x, "skipped_artifact", guard_alerts, format_notes) for x in (skipped_artifacts or [])
    ]
    for ug in ws_unsupported:
        safe_ug = _sanitize_gap_item(ug, "workspace.pattern", guard_alerts, format_notes)
        if safe_ug and safe_ug not in eff_skipped:
            eff_skipped.append(safe_ug)

    eff_unscanned_code = (
        int(remote_unscanned_code_count)
        if remote_unscanned_code_count is not None
        else _estimate_unscanned_code_from_trees(root_entries, sub_trees, manifest_texts)
    )

    if head_sha and effective_pin_locked:
        pin_ref = f"已锁版 Commit `{head_sha[:12]}`（完整 SHA `{head_sha}`，目录树与源码均按此确切 SHA 拉取）"
    elif head_sha:
        pin_ref = f"⚠️ 仅参考 Commit `{head_sha[:12]}`（未能全链路按 SHA 锁定，请勿直接作为锁版依据）"
    else:
        pin_ref = "⚠️ 未锁定 Commit SHA（克隆后请执行 `git rev-parse HEAD` 并交第 2 棒 `repo-shield` 补扫）"

    release_pin_note = ""
    if rel_tag:
        if rel_tag_sha and head_sha:
            same = (
                "是（与本次已扫 Commit 指向同一提交）"
                if rel_tag_sha.lower() == head_sha.lower()
                else f"否（tag 指向 `{rel_tag_sha[:12]}`，与本次已扫 Commit 不同，切勿混用！）"
            )
            release_pin_note = f"最新 Release Tag `{rel_tag}`（与本次锁版 Commit 是否一致：{same}）"
        else:
            q_tag = safe_cli_arg(rel_tag)
            if q_tag:
                # rel_tag 已通过严格白名单校验，安全构造带 ^{commit} 的单引号参数
                cmd_hint = f"，检出前须先核对 `git rev-parse --verify 'refs/tags/{rel_tag}^{{commit}}'`"
            else:
                cmd_hint = "（Tag 含非常规字符，已禁用命令示例，须人工核对）"
            release_pin_note = f"最新 Release Tag `{rel_tag}`（tag 对应 SHA 未知{cmd_hint}）"
    elif release_check_skipped_reason:
        release_pin_note = release_check_skipped_reason

    closure_incomplete = bool(safe_closure and safe_closure.get("status") == "UNKNOWN")
    has_coverage_gap = (not effective_pin_locked) or bool(eff_unfetched) or bool(eff_truncated) or bool(eff_skipped) or closure_incomplete
    if guard_alerts:
        pick_status = "ALERT"
        pick_status_label = "🚨 自保壳拦截到疑似提示词劫持 / 隐形走私 / 字段注入（高风险，严禁盲目信任或克隆！）"
    elif has_coverage_gap:
        pick_status = "INCOMPLETE"
        pick_status_label = "⚪ 测绘覆盖不完整（存在拉取失败/截断/上限跳过或未锁 SHA，须克隆隔离环境后交 repo-shield 全扫）"
    else:
        pick_status = "READY_FOR_SHIELD"
        pick_status_label = "🔵 找工具与拆件测绘完成（未执行深度安全审计；克隆/安装/拷码前请先交第 2 棒 repo-shield 排雷准入）"

    size_kb = int(repo_meta.get("size") or 0)
    has_heavy_infra = any("docker" in s.lower() or "数据库" in s for s in all_signals)
    has_zero_or_light_deps = any(
        ("零运行时" in s or "轻量" in s or "零依赖" in s)
        for s in all_signals
        if not s.startswith("🧩")
    )

    closure_level = (safe_closure or {}).get("heuristic_level", "")
    if pick_status == "ALERT":
        takeaway_hint = "🚨 自保壳红牌警报：仓库简介/文档或元数据命中疑似提示词劫持或隐形走私，严禁直接克隆运行，须立即拒用或隔离核查！"
    elif pick_status == "INCOMPLETE":
        takeaway_hint = "⚪ 测绘不完整：存在文件拉取失败、截断或未锁版 SHA，切勿直接放行，请浅克隆至隔离目录并交第 2 棒 `repo-shield` 全面排雷。"
    elif non_wheel_signals:
        takeaway_hint = "⚠️ 疑似非代码轮子（个人站/合集/笔记），请先确认是否真有可复用源码。"
    elif spdx in STRONG_COPYLEFT_LICENSES or spdx == "NONE":
        takeaway_hint = "🔒 协议受限：适合【只扒骨架/学架构】，切勿直接复制源码进闭源商用项目。"
    elif closure_level == "STANDALONE":
        takeaway_hint = (
            f"☑️ 单文件直拆候选（约 {safe_closure['total_lines']} 行、0 内部依赖、0 外部包；"
            "拷码或克隆前请先交第 2 棒 `repo-shield` 排雷准入）"
        )
    elif closure_level == "MICRO_CLOSURE":
        takeaway_hint = (
            f"☑️ 微闭包可拆件候选（仅需打包 {safe_closure['total_files']} 个文件 / 共 {safe_closure['total_lines']} 行，"
            f"外部包 {len(safe_closure['external_deps'])} 项；克隆/拷码前请先交第 2 棒 `repo-shield` 排雷准入）"
        )
    elif closure_level == "UNKNOWN":
        takeaway_hint = "⚪ 入口微闭包解析失败或拉取不全：请手动核查目标入口源码，并交第 2 棒 `repo-shield` 排雷。"
    elif has_zero_or_light_deps and not has_heavy_infra and size_kb < 5000:
        takeaway_hint = "☑️ 轻量轮子候选：依赖极轻，可用 `extract --entry <路径>` 进一步精准定位核心微闭包，并交第 2 棒 `repo-shield` 排雷。"
    elif has_heavy_infra or closure_level == "TIGHT":
        takeaway_hint = "🧱 偏重/高耦合项目：不建议直接整包塞入小项目，建议【只扒架构骨架】或独立评估；引入前必过 `repo-shield`。"
    else:
        takeaway_hint = "🔍 常规开源项目：建议横向对比 2~3 个候选后用 `extract` 看核心微闭包，克隆/安装前必过第 2 棒 `repo-shield`。"

    return {
        "version": VERSION,
        "full_name": safe_full_name,
        "html_url": safe_html_url,
        "homepage": safe_homepage,
        "description": safe_desc,
        "language": safe_language,
        "default_branch": safe_branch,
        "stars": stars,
        "forks": int(repo_meta.get("forks_count") or 0),
        "open_issues": int(repo_meta.get("open_issues_count") or 0),
        "size_kb": size_kb,
        "maintenance_tag": maint_tag,
        "license": spdx,
        "license_note": license_note,
        "latest_release": ({"tag_name": rel_tag, "published_at": rel_pub, "tag_sha": rel_tag_sha} if rel_tag else None),
        "head_commit": {"sha": head_sha, "short_sha": head_sha[:12], "date": head_date} if head_sha else None,
        "pin_locked": effective_pin_locked,
        "pin_ref": pin_ref,
        "release_pin_note": release_pin_note,
        "architecture_signals": {
            "has_tests": has_tests,
            "has_ci": has_ci,
            "is_monorepo": is_monorepo,
            "nested_subpackages_scanned": len(nested_subpkg_keys),
            "runtime_deps_count": total_runtime_deps,
            "entry_candidates": entry_candidates[:10],
            "entry_coupling": eff_coupling,
            "entry_closure": safe_closure,
        },
        "fetch_stats": fetch_stats or {},
        "pick_gate": {
            "status": pick_status,
            "status_label": pick_status_label,
            "remote_unscanned_code_count": eff_unscanned_code,
            "guard_alerts": guard_alerts,
            "format_notes": format_notes[:20],
            "config_clues": config_clues,
            "unfetched_artifacts": eff_unfetched,
            "truncated_artifacts": eff_truncated,
            "skipped_artifacts": eff_skipped,
            "next_stage_skill": "repo-shield",
        },
        "signals": all_signals,
        "takeaway_hint": takeaway_hint,
        "root_tree": root_tree[:40],
        "sub_trees": safe_sub_trees,
        "manifests": manifests,
        "readme_excerpt": readme_excerpt,
        "quickstart_snippet": quickstart_snippet,
    }

