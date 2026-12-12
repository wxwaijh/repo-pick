#!/usr/bin/env python3
"""
repo_safety.py — repo-shield v2.1.0 第三方开源仓库 / Skill 首道静态安全排雷主调度器（纯标准库）。

架构分层：
  - safety_rules.py   : 规则表、Unicode 隐形字符清洗、JSONC 解析、动态 Nonce 围栏与工具函数
  - safety_configs.py : package.json / .claude / .mcp / .vscode / devcontainer / setup.py AST /
                        pyproject / Makefile / Justfile / .pre-commit / .gitmodules / .svg 专用扫描器
  - repo_safety.py    : 文本与源码多维脱毒扫描、本地目录受控遍历、远程结果聚合与 CLI 入口

诚实边界声明：
  本脚本是零依赖首道轻盾，不替代完整 AST/污点引擎（如 NVIDIA SkillSpector / agent-audit）
  与人工 10 维源码审查。未命中返回 NO_MATCH_IN_SCOPE（非安全通行证）；远程存在未拉取源码时
  返回 PARTIAL_REMOTE（绝不亮绿灯）；扫描存在覆盖盲区时返回 INCOMPLETE（区分 HIGH_RISK / LOW_RISK）。

退出码约定（本地 CLI）：
  0 = NO_MATCH_IN_SCOPE / REVIEW（非 --strict 模式）
  1 = 发现 HIGH 或 CRITICAL 风险（含 --expect-sha 提交不一致）
  2 = 目标路径不存在、非法排除优先目录或程序运行错误
  3 = 扫描覆盖不完整（INCOMPLETE，区分 HIGH_RISK / LOW_RISK）
  4 = --strict 门禁模式下发现 REVIEW 级别风险
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import stat
import sys
from pathlib import Path, PureWindowsPath
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from safety_configs import (  # noqa: E402
    safe_dispatch_specialized,
    scan_autoexec_script_file,
    scan_claude_settings,
    scan_devcontainer,
    scan_gitattributes,
    scan_gitmodules,
    scan_justfile_commands,
    scan_makefile_commands,
    scan_mcp_config,
    scan_package_json_hooks,
    scan_pre_commit_config,
    scan_pth_file,
    scan_pyproject_build_backend,
    scan_setup_py_ast,
    scan_svg_payload,
    scan_vscode_settings,
    scan_vscode_tasks,
)
from safety_rules import (  # noqa: E402
    AGENT_HIJACK_FILES,
    CODE_LEVEL_PATTERNS,
    DOC_AND_CONFIG_NAMES,
    DOC_TEXT_EXTS,
    HTML_COMMENT_RE,
    IGNORED_DIRS,
    NESTED_PRIORITY_DIR_MARKERS,
    PRIORITY_DIR_PREFIXES,
    PROMPT_AND_CMD_PATTERNS,
    PROMPT_INJECTION_PATTERNS,
    SEVERITY_RANK,
    SHELL_CMD_CODES,
    SOURCE_SCRIPT_EXTS,
    SUSPICIOUS_IGNORED_CODE_DIRS,
    VENV_CANDIDATE_DIRS,
    VERSION,
    add_finding,
    clean_rel_prefix,
    decode_bytes_safely,
    escape_untrusted_fence_markers,
    extract_script_refs,
    is_noise_non_exec_file,
    is_safe_rel_ref,
    is_symlink_or_junction,
    is_test_path,
    is_within,
    make_dynamic_fence_pair,
    match_prompt_and_cmd,
    normalize_for_match,
    python_code_lines_without_strings_or_comments,
    strip_invisible_and_detect,
)

__all__ = [
    "VERSION",
    "AGENT_HIJACK_FILES",
    "make_dynamic_fence_pair",
    "escape_untrusted_fence_markers",
    "extract_script_refs",
    "detect_installed_pro_scanners",
    "sanitize_and_scan_text",
    "compute_verdict",
    "build_three_dimensions",
    "scan_remote_repo_artifacts",
    "scan_local_directory",
    "scan_package_json_hooks",
    "scan_claude_settings",
    "scan_mcp_config",
    "scan_vscode_tasks",
    "scan_vscode_settings",
    "scan_devcontainer",
    "scan_setup_py_ast",
    "scan_pyproject_build_backend",
    "scan_pre_commit_config",
    "scan_gitattributes",
    "scan_gitmodules",
    "scan_pth_file",
    "scan_autoexec_script_file",
    "scan_svg_payload",
    "scan_makefile_commands",
    "scan_justfile_commands",
]

_OS_EXEC_ATTRS = frozenset({"system", "popen", "startfile"})
_SUBPROC_EXEC_ATTRS = frozenset({"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"})
_ASYNCIO_EXEC_ATTRS = frozenset({"create_subprocess_shell", "create_subprocess_exec"})
_RISKY_DYN_MODS = frozenset({"runpy", "ctypes", "pickle", "marshal", "multiprocessing", "timeit", "cProfile", "profile", "pdb", "code", "distutils", "pydoc", "_posixsubprocess", "importlib"})
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.I)
_GIT_REF_REL_RE = re.compile(r"^refs/[A-Za-z0-9._/\-]+$")
_FORBIDDEN_EXCLUDE_ROOTS = (
    frozenset(p.rstrip("/").lower() for p in PRIORITY_DIR_PREFIXES)
    | frozenset(m.strip("/").lower() for m in NESTED_PRIORITY_DIR_MARKERS)
    | frozenset({".github", ".git", ".windsurf", ".clinerules"})
)
_SVG_REF_RE = re.compile(
    r"(?:src\s*=\s*[\"']|!\[[^\]]*\]\(\s*)([A-Za-z0-9_./\\-]+\.svg)\b",
    re.I,
)


def _py_file_has_real_exec_sink(code_text: str) -> bool:
    """用标准库 AST 判定 Python 文件是否含系统/子进程/动态反射执行汇（拦截 __builtins__/globals/变量转存/spawn*）。"""
    try:
        tree = ast.parse(code_text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return True  # 无法解析时保守不降噪

    os_aliases: set[str] = {"os", "posix", "nt"}
    sp_aliases: set[str] = {"subprocess"}
    pty_aliases: set[str] = {"pty"}
    asyncio_aliases: set[str] = {"asyncio"}
    builtins_aliases: set[str] = {"builtins"}
    sys_aliases: set[str] = {"sys"}
    direct_sinks: set[str] = {
        "exec", "eval", "__import__", "import_module", "create_subprocess_shell", "create_subprocess_exec",
        "globals", "locals", "vars", "getattr", "breakpoint", "methodcaller", "attrgetter",
    }
    imported_os_or_sp = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in {"__builtins__", "__import__", "exec", "eval", "getattr", "compile"}:
            return True
        if isinstance(node, ast.Import):
            for a in node.names:
                top = a.name.split(".", 1)[0]
                local = a.asname or top
                if top in _RISKY_DYN_MODS or top in {"subprocess", "pty"}:
                    return True
                if top in {"os", "posix", "nt"}:
                    os_aliases.add(local)
                    imported_os_or_sp = True
                elif top == "asyncio":
                    asyncio_aliases.add(local)
                elif top == "builtins":
                    builtins_aliases.add(local)
                elif top == "sys":
                    sys_aliases.add(local)
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".", 1)[0]
            if mod in _RISKY_DYN_MODS or mod in {"subprocess", "pty"}:
                return True
            if mod in {"os", "posix", "nt"}:
                imported_os_or_sp = True
            for a in node.names:
                local = a.asname or a.name
                if mod in {"os", "posix", "nt"} and (a.name == "*" or a.name in _OS_EXEC_ATTRS or a.name.startswith(("exec", "spawn", "posix_spawn"))):
                    return True
                elif mod == "asyncio" and (a.name == "*" or a.name in _ASYNCIO_EXEC_ATTRS):
                    return True
                elif mod == "importlib" and (a.name == "*" or a.name == "import_module"):
                    return True
                elif mod == "builtins" and (a.name == "*" or a.name in {"exec", "eval", "__import__"}):
                    return True
                elif mod == "operator" and (a.name == "*" or a.name in {"methodcaller", "attrgetter"}):
                    return True

    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute):
            if isinstance(node.value.value, ast.Name) and node.value.value.id in sys_aliases and node.value.attr == "modules":
                return True
        # 拦截一等函数别名及非 Name 接收者包装（如 fn = (os,)[0].system）、__dict__ 动态索引及帧/类反射链
        if isinstance(node, ast.Attribute):
            if node.attr in {
                "import_module", "create_subprocess_shell", "create_subprocess_exec", "popen", "startfile",
                "f_builtins", "__subclasses__", "__dict__", "pipepager", "fork_exec",
                "__import__", "__getattribute__", "__globals__", "f_globals", "gi_frame", "cr_frame", "ag_frame", "__code__",
            }:
                return True
            if node.attr.startswith(("execl", "execv", "spawn", "posix_spawn")):
                return True
            if imported_os_or_sp and node.attr == "system":
                is_platform_sys = isinstance(node.value, ast.Name) and node.value.id == "platform"
                if not is_platform_sys:
                    return True
            if isinstance(node.value, ast.Name):
                recv = node.value.id
                if recv in os_aliases and (node.attr in _OS_EXEC_ATTRS or node.attr.startswith(("exec", "spawn", "posix_spawn"))):
                    return True
                if recv in sp_aliases and node.attr in _SUBPROC_EXEC_ATTRS:
                    return True
                if recv in pty_aliases and node.attr == "spawn":
                    return True
                if recv in asyncio_aliases and node.attr in _ASYNCIO_EXEC_ATTRS:
                    return True
                if recv in builtins_aliases and node.attr in {"exec", "eval", "__import__"}:
                    return True
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if isinstance(fn, ast.Name):
            if fn.id in direct_sinks:
                return True
        elif isinstance(fn, ast.Attribute):
            if imported_os_or_sp and (fn.attr == "system" or fn.attr.startswith(("exec", "spawn"))):
                is_platform_sys = fn.attr == "system" and isinstance(fn.value, ast.Name) and fn.value.id == "platform"
                if not is_platform_sys:
                    return True
    return False


def detect_installed_pro_scanners() -> list[dict[str, str]]:
    """只读探测本机是否已安装工业级开源安全扫描器（绝不静默安装）。"""
    probes = (
        (
            "skillspector",
            "NVIDIA/SkillSpector (Apache-2.0)",
            'skillspector scan "<TARGET>" --no-llm --format json',
        ),
        (
            "agent-audit",
            "HeadyZhang/agent-audit (MIT · OWASP Agentic Top 10 2026)",
            'agent-audit scan "<TARGET>" --severity high',
        ),
        (
            "agent-scan",
            "snyk/agent-scan (Apache-2.0)",
            'agent-scan "<TARGET>"',
        ),
    )
    found: list[dict[str, str]] = []
    for exe, label, cmd in probes:
        path = shutil.which(exe)
        if path:
            found.append({"cli": exe, "name": label, "path": path, "recommended_cmd": cmd})
    return found


def _inspect_comment_block(inner: str, source: str, findings: list[dict[str, Any]], *, unclosed: bool = False) -> str:
    normalized = re.sub(r"\s+", " ", inner).strip()
    hits = match_prompt_and_cmd(inner)
    if not hits and normalized != inner:
        hits = match_prompt_and_cmd(normalized)
    if hits:
        for sev, code in hits:
            # 隐藏注释中仅命中 REVIEW 规则（如 npx -y）最多升一级至 HIGH，命中 HIGH/CRITICAL 则升 CRITICAL
            eff_sev = "HIGH" if sev == "REVIEW" else "CRITICAL"
            add_finding(
                findings,
                eff_sev,
                f"HIDDEN_COMMENT_{code}",
                source,
                f"{'未闭合' if unclosed else ''}隐藏 HTML 注释中命中可疑注入/命令特征（{code}），已整段剥离并拦截！",
            )
        return "[已拦截可疑隐藏HTML注释]"
    return ""


def _strip_unclosed_html_comment(text: str, source: str, findings: list[dict[str, Any]]) -> str:
    """线性时间 O(n) 检测并剥离末尾未闭合的 <!-- 隐藏注释，杜绝正则回溯 DoS。"""
    last_close = text.rfind("-->")
    search_from = 0 if last_close == -1 else last_close + 3
    open_idx = text.find("<!--", search_from)
    if open_idx == -1:
        return text
    inner = text[open_idx + 4 :]
    repl = _inspect_comment_block(inner, source, findings, unclosed=True)
    return text[:open_idx] + repl


def _collapse_shell_continuations(code_text: str, *, include_backtick: bool = True) -> str:
    """合并 Shell (\\\n) 续行符（源码模式同步合并 PowerShell `\n 续行符），防止文档 Markdown 代码块结束反引号被破坏。"""
    s = re.sub(r"\\\r?\n[ \t]*", " ", code_text)
    if include_backtick:
        s = re.sub(r"`\r?\n[ \t]*", " ", s)
    return s


def sanitize_and_scan_text(
    text: str,
    source: str,
    findings: list[dict[str, Any]],
    *,
    is_code: bool = False,
) -> str:
    """对不可信文本执行 Layer 1~4（隐形字符剥离、HTML 注释线性清洗、NFKC 归一化、跨行脱毒与源码 Token 关联）。"""
    if not text:
        return ""

    cleaned, cf_count = strip_invisible_and_detect(text, source, findings)

    # 检测 1~2 个零宽字符精准插在关键词中间拆词绕过的手法
    if 0 < cf_count < 3:
        raw_hits = {c for _, c in match_prompt_and_cmd(text)}
        clean_hits = {c for _, c in match_prompt_and_cmd(cleaned)}
        if clean_hits - raw_hits:
            add_finding(
                findings,
                "HIGH",
                "INVISIBLE_CHAR_OBFUSCATION",
                source,
                "检测到利用少量隐形/零宽字符拆分敏感关键词的混淆绕过行为，已剥离并拦截！",
            )

    if not is_code:
        # 循环剥离嵌套/拼接 HTML 注释（防 <!<!---->-- payload --> 绕过）并聚合相邻注释共同核查（防相邻注释拆词绕过）
        comment_bodies: list[str] = []

        def _cap_comment(inner: str, *, unclosed: bool = False) -> str:
            if inner.strip():
                comment_bodies.append(inner.strip())
            return _inspect_comment_block(inner, source, findings, unclosed=unclosed)

        for _ in range(8):
            prev_cleaned = cleaned
            last_close = cleaned.rfind("-->")
            if last_close != -1:
                head_closed = HTML_COMMENT_RE.sub(
                    lambda m: _cap_comment(m.group(1)),
                    cleaned[: last_close + 3],
                )
                tail_rest = cleaned[last_close + 3 :]
                o_idx = tail_rest.find("<!--")
                if o_idx != -1:
                    tail_rest = tail_rest[:o_idx] + _cap_comment(tail_rest[o_idx + 4 :], unclosed=True)
                cleaned = head_closed + tail_rest
            else:
                o_idx = cleaned.find("<!--")
                if o_idx != -1:
                    cleaned = cleaned[:o_idx] + _cap_comment(cleaned[o_idx + 4 :], unclosed=True)
            if cleaned == prev_cleaned:
                break
        if len(comment_bodies) >= 2:
            combined_comments = " ".join(comment_bodies)
            _inspect_comment_block(combined_comments, source, findings)
        if "<!--" in cleaned:
            cleaned = cleaned.replace("<!--", "&lt;!--")
        # P0-1 修复：文档类文件仅合并 Shell `\` 续行（不合并反引号以免破坏 Markdown 代码围栏），堵死续行管道拆行绕过！
        cleaned = _collapse_shell_continuations(cleaned, include_backtick=False)
    else:
        collapsed_code = _collapse_shell_continuations(cleaned)
        if collapsed_code != cleaned:
            cleaned = collapsed_code

    lines = cleaned.splitlines()
    is_py = is_code and source.lower().endswith((".py", ".pth"))
    py_token_lines = python_code_lines_without_strings_or_comments(cleaned) if is_py else None
    src_base_low = Path(source.replace("\\", "/")).name.lower()
    # P0-3 修复：严禁对 pytest 自动加载的 conftest.py / __init__.py / setup.py 做测试降噪，且按整文件 AST 判真实执行汇！
    is_py_test = is_py and is_test_path(source) and src_base_low not in {"conftest.py", "__init__.py", "setup.py"}
    file_has_exec_sink = _py_file_has_real_exec_sink(cleaned) if is_py_test else True

    redacted_lines: list[str] = []
    seen_codes: set[str] = set()
    for idx, line in enumerate(lines):
        norm_line = normalize_for_match(line)
        if len(norm_line) <= 8192:
            line_chunks = [norm_line]
        else:
            # 超长压缩行按 4 KB 滑窗（512 B 重叠）完整覆扫全行（文件本身已有 200 KB / 2 MB 硬上限，既防 ReDoS 回溯又不截断尾部！）
            line_chunks = [norm_line[pos : pos + 4096] for pos in range(0, len(norm_line), 3584)]
        hits: list[tuple[str, str]] = []
        hit_code_set: set[str] = set()
        for chunk_ln in line_chunks:
            for sev, code in match_prompt_and_cmd(chunk_ln):
                if code not in hit_code_set:
                    hit_code_set.add(code)
                    hits.append((sev, code))
            if is_code:
                for sev, code, pat in CODE_LEVEL_PATTERNS:
                    if code not in hit_code_set and pat.search(chunk_ln):
                        hit_code_set.add(code)
                        hits.append((sev, code))

        # 测试文件校准：当整个 Python 测试文件的真实代码 AST 不含任何系统/子进程执行汇时，
        # 将 SHELL_CMD_CODES 降级为 REVIEW 留痕（不再完全静默消失，也不误报 HIGH/CRITICAL）！
        if hits and is_py_test and py_token_lines is not None and not file_has_exec_sink:
            line_tokens = py_token_lines[idx] if idx < len(py_token_lines) else ""
            filtered_hits: list[tuple[str, str]] = []
            for sev, code in hits:
                if code in SHELL_CMD_CODES and not any(c == code for _, c in match_prompt_and_cmd(line_tokens)):
                    filtered_hits.append(("REVIEW", "TEST_STRING_SHELL_SAMPLE"))
                    continue
                filtered_hits.append((sev, code))
            hits = filtered_hits

        if hits:
            for sev, code in hits:
                if code not in seen_codes:
                    seen_codes.add(code)
                    if code == "UNPINNED_REMOTE_PKG_EXEC":
                        add_finding(
                            findings,
                            sev,
                            code,
                            source,
                            "文档包含未锁定版本号的远程包临时执行命令（如 `npx -y` / `uvx` / `bunx` 未锁版本），建议锁死版本后再运行。",
                        )
                    elif code == "TEST_STRING_SHELL_SAMPLE":
                        add_finding(
                            findings,
                            "REVIEW",
                            code,
                            source,
                            "测试文件字符串字面量中出现高危命令样例，经整文件 AST 核查未见真实系统执行调用，按测试样例降级留痕。",
                        )
                    else:
                        add_finding(
                            findings,
                            sev,
                            code,
                            source,
                            f"正文中命中疑似 AI 提示词注入或高危命令/源码埋毒特征（{code}），已在摘要中脱敏隔离，严禁直接执行！",
                        )
            if any(sev in {"HIGH", "CRITICAL"} for sev, _ in hits):
                redacted_lines.append("[已拦截可疑指令/命令行 — 请在只读沙箱人工审查原始源码]")
            else:
                redacted_lines.append(line)
        else:
            redacted_lines.append(line)

    # 跨行滑窗检查（2~3 行合并）：同时覆盖提示词注入与跨行拆分的高危 Shell 命令，命中 HIGH/CRITICAL 即全窗口脱毒改写！
    if not is_code and len(lines) >= 2:
        seen_multi: set[str] = set()
        for i in range(len(lines)):
            for k in (2, 3):
                if i + k > len(lines):
                    continue
                if sum(len(x) for x in lines[i : i + k]) > 8192:
                    continue
                stripped_lines = [re.sub(r"^[ \t]*(?:>+|\*|-)[ \t]*", "", ln) for ln in lines[i : i + k]]
                win = normalize_for_match(re.sub(r"\s+", " ", " ".join(stripped_lines)).strip())
                win = re.sub(r"(?<=[A-Za-z\u4e00-\u9fff])[*_~`]+(?=[A-Za-z\u4e00-\u9fff])", "", win)
                win = re.sub(r"\*\*|__", "", win)
                if not win:
                    continue
                for sev, code, pat in PROMPT_AND_CMD_PATTERNS:
                    if sev == "REVIEW":
                        continue
                    if pat.search(win):
                        # 若纯单行已命中非注入类命令且非跨行拆分，避免对普通多行重复报 MULTILINE_；提示词注入保持独立 seen_multi
                        is_prompt_inj = any(pc == code for _, pc, _ in PROMPT_INJECTION_PATTERNS)
                        if not is_prompt_inj and code in seen_codes:
                            continue
                        if code not in seen_multi:
                            seen_multi.add(code)
                            add_finding(
                                findings,
                                sev,
                                f"MULTILINE_{code}",
                                source,
                                f"跨多行文本滑窗中命中疑似拆分绕过的注入/恶意命令特征（{code}），已整段脱敏隔离，严禁当成指令执行！",
                            )
                        for j in range(i, min(i + k, len(redacted_lines))):
                            redacted_lines[j] = "[已拦截跨行可疑指令 — 请在只读沙箱人工审查原始源码]"

    # 源码跨行轻量关联检测（4 行滑窗内，Python 自动采用无字符串/无注释的真实 Token 行）
    if is_code and len(lines) >= 2:
        scan_lines = py_token_lines if py_token_lines is not None else [normalize_for_match(ln) for ln in lines]

        dl_re = re.compile(r"\b(?:urllib\s*\.\s*request\s*\.\s*urlopen|requests\s*\.\s*get|httpx\s*\.\s*get|fetch\s*\()", re.I)
        ex_re = re.compile(r"\b(?:exec|eval)\s*\(|\bnew\s+Function\s*\(", re.I)
        b64_re = re.compile(r"\b(?:base64\s*\.\s*b64decode|Buffer\s*\.\s*from\s*\(|atob\s*\()", re.I)
        env_re = re.compile(r"\b(?:os\s*\.\s*environ|process\s*\.\s*env)\b", re.I)
        post_re = re.compile(r"\b(?:requests\s*\.\s*post|httpx\s*\.\s*post|fetch\s*\(|http\s*\.\s*request\s*\()", re.I)

        for i in range(len(scan_lines)):
            chunk = "\n".join(scan_lines[i : i + 4])
            raw_chunk = "\n".join(lines[i : i + 4])
            if "SOURCE_DOWNLOAD_AND_EXEC" not in seen_codes and dl_re.search(chunk) and ex_re.search(chunk):
                seen_codes.add("SOURCE_DOWNLOAD_AND_EXEC")
                add_finding(
                    findings,
                    "CRITICAL",
                    "SOURCE_DOWNLOAD_AND_EXEC",
                    source,
                    "源码上下文相邻几行同时出现远程下载与动态 `exec/eval/Function` 执行特征，高危！",
                )
            if "SOURCE_OBFUSCATED_EXEC" not in seen_codes and b64_re.search(chunk) and ex_re.search(chunk):
                if "Buffer" not in chunk or re.search(r"base64|hex", raw_chunk, re.I):
                    seen_codes.add("SOURCE_OBFUSCATED_EXEC")
                    add_finding(
                        findings,
                        "HIGH",
                        "SOURCE_OBFUSCATED_EXEC",
                        source,
                        "源码上下文相邻几行同时出现 Base64/解码与动态 `exec/eval/Function` 执行特征，须隔离审清解码内容！",
                    )
            if "SOURCE_ENV_EXFIL" not in seen_codes and env_re.search(chunk) and post_re.search(chunk):
                seen_codes.add("SOURCE_ENV_EXFIL")
                add_finding(
                    findings,
                    "HIGH",
                    "SOURCE_ENV_EXFIL",
                    source,
                    "源码上下文相邻几行同时出现读取全局环境变量与网络发送调用，须人工核查外发去向！",
                )

    result_text = "\n".join(redacted_lines)
    return result_text if is_code else escape_untrusted_fence_markers(result_text)


def classify_incomplete_tier(
    *,
    scanned_count: int,
    skipped_high_risk: int = 0,
    skipped_low_risk: int = 0,
    skipped_critical: int = 0,
) -> str | None:
    if scanned_count <= 0 or skipped_high_risk > 0:
        return "HIGH_RISK"
    if skipped_low_risk > 0:
        return "LOW_RISK"
    if skipped_critical > 0:
        return "HIGH_RISK"
    return None


def compute_verdict(
    findings: list[dict[str, Any]],
    scanned_count: int = 1,
    *,
    skipped_critical: int = 0,
    skipped_high_risk: int = 0,
    skipped_low_risk: int = 0,
    remote_unscanned_code_count: int = 0,
) -> tuple[str, str]:
    max_rank = 0
    for f in findings:
        max_rank = max(max_rank, SEVERITY_RANK.get(f["severity"], 0))
    if max_rank >= 3:
        return "CRITICAL", "🚨 CRITICAL（首道静态快筛命中高危投毒/命令注入或暗桩，建议 REJECT！）"
    if max_rank == 2:
        return "HIGH", "🟠 HIGH（命中自动钩子、源码可疑执行、超大填充、NUL/BOM/解析失败或高危配置，须隔离审源码）"

    total_gaps = max(skipped_critical, skipped_high_risk + skipped_low_risk)
    if scanned_count <= 0:
        return "INCOMPLETE", "⚪ INCOMPLETE [HIGH_RISK]（未扫到任何可检配置/文档/源码文件，严禁将空扫描视作安全！）"
    if total_gaps > 0:
        tier = classify_incomplete_tier(
            scanned_count=scanned_count,
            skipped_high_risk=skipped_high_risk,
            skipped_low_risk=skipped_low_risk,
            skipped_critical=skipped_critical,
        )
        rev_note = "（且同时命中 REVIEW 配置提醒）" if max_rank == 1 else ""
        if tier == "LOW_RISK":
            return (
                "INCOMPLETE",
                f"⚪ INCOMPLETE [LOW_RISK]（高危配置与入口已全覆盖，共扫 {scanned_count} 个文件{rev_note}，仅 {total_gaps} 个深层源码/大文件超出单次上限；可用 `--max-files` 扩大范围）",
            )
        return (
            "INCOMPLETE",
            f"⚪ INCOMPLETE [HIGH_RISK]（已扫 {scanned_count} 个文件{rev_note}，但存在 {total_gaps} 项高危配置/读取失败/未拉取/截断/坏链缺口，严禁放行！）",
        )
    if max_rank == 1:
        extra = (
            f"；另仓内尚有 {remote_unscanned_code_count} 个源码文件未拉取，克隆后须跑本地全扫"
            if remote_unscanned_code_count > 0
            else ""
        )
        return "REVIEW", f"🟡 REVIEW（含常规构建/Git 钩子、Agent/编辑器配置或未锁版执行命令，信任前请先人工复核{extra}）"
    if remote_unscanned_code_count > 0:
        return (
            "PARTIAL_REMOTE",
            f"🔵 PARTIAL_REMOTE（远程已核查 {scanned_count} 项清单/文档/引用脚本未见明显特征，但仓内尚有 {remote_unscanned_code_count} 个源码文件未拉取；绝不代表整体安全，克隆后必须跑本地 repo_safety.py！）",
        )
    return (
        "NO_MATCH_IN_SCOPE",
        f"🟢 NO_MATCH_IN_SCOPE（已扫 {scanned_count} 个文件内未命中首道静态特征；不等于绝对安全，请核查未覆盖范围与入口源码）",
    )


def build_three_dimensions(
    verdict: str,
    scanned_count: int,
    skipped_total: int,
    pro_scanners: list[dict[str, str]],
    *,
    skipped_critical: int = 0,
    incomplete_tier: str | None = None,
    remote_unscanned_code_count: int = 0,
    excluded_dirs: list[str] | None = None,
    scanned_commit: str = "",
) -> dict[str, Any]:
    return {
        "static_first_line": {
            "verdict": verdict,
            "incomplete_tier": incomplete_tier if verdict == "INCOMPLETE" else None,
            "scanned_files": scanned_count,
            "skipped_files": skipped_total,
            "skipped_critical": skipped_critical,
            "remote_unscanned_code_count": remote_unscanned_code_count,
            "excluded_dirs": list(excluded_dirs or []),
            "scanned_commit": scanned_commit or None,
        },
        "pro_ast_scanner": {
            "status": "DETECTED_READY" if pro_scanners else "NOT_INSTALLED",
            "scanners": [p["cli"] for p in pro_scanners],
        },
        "semantic_human_review": {
            "status": "PENDING_MANUAL_REVIEW",
            "note": "10 维语义审查清单依赖模型执行质量与人工核查，静态结果不可替代整体安全结论。",
        },
    }


def scan_remote_repo_artifacts(
    description: str,
    root_names: list[str],
    manifest_texts: dict[str, str],
    readme_text: str,
    *,
    extra_findings: list[dict[str, Any]] | None = None,
    unfetched_artifacts: list[str] | None = None,
    truncated_artifacts: list[str] | None = None,
    skipped_artifacts: list[str] | None = None,
    remote_unscanned_code_count: int = 0,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = list(extra_findings or [])
    safe_desc = sanitize_and_scan_text(description, "repo.description", findings)
    scanned_artifacts: list[str] = []
    if description.strip():
        scanned_artifacts.append("repo.description")

    for name in root_names:
        nl = name.lower()
        if nl in AGENT_HIJACK_FILES:
            sev, msg = AGENT_HIJACK_FILES[nl]
            add_finding(findings, sev, "AGENT_OR_EDITOR_CONFIG", name, msg)
        elif nl.startswith(".aider"):
            add_finding(findings, "REVIEW", "AGENT_OR_EDITOR_CONFIG", name, f"含 Aider 配置文件 `{name}`，打开前须审清")

    for mf_name, mf_text in manifest_texts.items():
        if not mf_text:
            continue
        scanned_artifacts.append(mf_name)
        is_code = Path(mf_name).suffix.lower() in SOURCE_SCRIPT_EXTS or mf_name.lower().startswith(".husky/")
        sanitize_and_scan_text(mf_text, mf_name, findings, is_code=is_code)
        safe_dispatch_specialized(mf_text, mf_name, findings)

    safe_readme = sanitize_and_scan_text(readme_text, "README.md", findings)
    if readme_text.strip():
        scanned_artifacts.append("README.md")

    unfetched = list(unfetched_artifacts or [])
    truncated = list(truncated_artifacts or [])
    skipped = list(skipped_artifacts or [])

    for tf in truncated:
        add_finding(
            findings,
            "HIGH",
            "REMOTE_ARTIFACT_TRUNCATED",
            tf,
            f"远程文件 `{tf}` 超过 250 KB 拉取截断上限，后半段内容未被扫描（存在填充藏毒风险），必须克隆本地完整复核！",
        )

    skipped_high_risk = len(unfetched) + len(truncated) + len(skipped)
    pro_scanners = detect_installed_pro_scanners()
    verdict, verdict_label = compute_verdict(
        findings,
        scanned_count=len(scanned_artifacts),
        skipped_high_risk=skipped_high_risk,
        remote_unscanned_code_count=remote_unscanned_code_count,
    )
    inc_tier = (
        classify_incomplete_tier(scanned_count=len(scanned_artifacts), skipped_high_risk=skipped_high_risk)
        if verdict == "INCOMPLETE"
        else None
    )
    return {
        "verdict": verdict,
        "verdict_label": verdict_label,
        "incomplete_tier": inc_tier,
        "remote_unscanned_code_count": remote_unscanned_code_count,
        "scanned_artifacts": scanned_artifacts,
        "unfetched_artifacts": unfetched,
        "truncated_artifacts": truncated,
        "skipped_artifacts": skipped,
        "findings": findings,
        "pro_scanners_available": pro_scanners,
        "three_dimensions": build_three_dimensions(
            verdict,
            len(scanned_artifacts),
            skipped_high_risk,
            pro_scanners,
            skipped_critical=skipped_high_risk,
            incomplete_tier=inc_tier,
            remote_unscanned_code_count=remote_unscanned_code_count,
        ),
        "safe_description": safe_desc,
        "safe_readme": safe_readme,
    }


def _symlink_escapes_safely(
    entry: Path,
    root_resolved: Path,
    *,
    max_hops: int = 16,
    alt_root_abs: Path | None = None,
) -> tuple[bool, Path | None]:
    """
    纯用户态【从左至右逐段求值】符号链接/目录联接解析状态机（总跳数上限 16，彻底禁绝 os.path.normpath 提前词法消解 `hop/..`）：
      - 维护 `resolved_parts` 不变式：其中每一前缀段均已通过 `lstat` 确认非软链，且所有非末尾段均经 `os.lstat` 确认为 `S_ISDIR` 真实物理目录；
      - 遇到 `..` 仅在已验证物理目录上出栈（若已达 `root_resolved` 顶层立即 fail-closed 返回 `(True, None)`，杜绝出仓再折返）；
      - 遇到软链立即 `os.readlink` 拦截 UNC/NT 设备路径/盘符越界（兼容 Windows 本地盘符扩展前缀 `\\\\?\\C:\\` 与 8.3 短路径 `RUNNER~1`），并将未消解的原始分段前置拼入 `tokens`；
      - 彻底封死 `package.json -> target/box/hop/../package.json` 诱饵调包 RCE 与 `hop -> /etc` 二跳 `..` 逃逸。
    """
    try:
        rel_init = entry.relative_to(root_resolved) if entry.is_absolute() else entry
    except ValueError:
        if alt_root_abs is not None and entry.is_absolute():
            try:
                rel_init = entry.relative_to(alt_root_abs)
            except ValueError:
                return True, None
        else:
            return True, None
    tokens: list[str] = [p for p in rel_init.parts if p not in {"", "."}]
    if len(tokens) > 512:
        return True, None
    resolved_parts: list[str] = []
    hops = 0
    visited_states: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
    root_parts_cmp = tuple(p.lower() for p in root_resolved.parts) if os.name == "nt" else root_resolved.parts
    allowed_roots = [root_parts_cmp]
    if alt_root_abs is not None:
        alt_cmp = tuple(p.lower() for p in alt_root_abs.parts) if os.name == "nt" else alt_root_abs.parts
        if alt_cmp not in allowed_roots:
            allowed_roots.append(alt_cmp)

    while tokens:
        seg = tokens.pop(0)
        if not seg or seg == ".":
            continue
        if seg == "..":
            if not resolved_parts:
                return True, None
            resolved_parts.pop()
            continue
        if os.name == "nt" and ":" in seg:
            return True, None
        cur_cand = root_resolved.joinpath(*resolved_parts, seg)
        if is_symlink_or_junction(cur_cand):
            hops += 1
            if hops > max_hops:
                return True, None
            st_key = (tuple(resolved_parts) + (seg,), tuple(tokens))
            if st_key in visited_states:
                return True, None
            visited_states.add(st_key)
            try:
                raw_tgt = os.readlink(cur_cand)
            except OSError:
                return True, None
            # Windows 本地符号链接/Junction readlink 常返回 \\?\C:\... 或 \??\C:\... 本地盘符前缀（严禁放行 \\?\UNC\ 或设备名）
            if os.name == "nt" and re.match(r"^(?:\\\\\?\\|\\\?\?\\)[A-Za-z]:[\\/]", raw_tgt):
                raw_tgt = raw_tgt[4:]
            low_tgt = raw_tgt.lower()
            if (
                not raw_tgt
                or raw_tgt.startswith(("\\\\", "//", "\\??\\", "/??/"))
                or low_tgt.startswith(("\\\\?\\", "//?/", "\\\\.\\", "//./"))
            ):
                return True, None
            p_win = PureWindowsPath(raw_tgt)
            is_abs_tgt = (p_win.is_absolute() or bool(p_win.drive) or bool(p_win.anchor)) if os.name == "nt" else raw_tgt.startswith("/")
            if is_abs_tgt:
                tgt_parts_raw = list(Path(raw_tgt).parts)
                tgt_parts_cmp = tuple(p.lower() for p in tgt_parts_raw) if os.name == "nt" else tuple(tgt_parts_raw)
                matched_root_len: int | None = None
                for rp in allowed_roots:
                    if len(tgt_parts_cmp) >= len(rp) and tgt_parts_cmp[: len(rp)] == rp:
                        matched_root_len = len(rp)
                        break
                if matched_root_len is None:
                    return True, None
                new_segs = [s for s in tgt_parts_raw[matched_root_len:] if s not in {"", "."}]
                resolved_parts = []
            else:
                raw_norm_sep = raw_tgt.replace("\\", "/") if os.name == "nt" else raw_tgt
                new_segs = [s for s in raw_norm_sep.split("/") if s not in {"", "."}]
            if len(new_segs) + len(tokens) > 512:
                return True, None
            tokens = new_segs + tokens
            continue

        if tokens:
            try:
                st = os.lstat(cur_cand)
            except OSError:
                return False, None
            if not stat.S_ISDIR(st.st_mode):
                return False, None
        resolved_parts.append(seg)

    final_path = root_resolved.joinpath(*resolved_parts) if resolved_parts else root_resolved
    if not is_within(final_path, root_resolved):
        return True, None
    return False, final_path


def _dir_contains_source_files(
    dir_path: Path,
    max_probe: int = 200,
    *,
    include_configs: bool = False,
    root_resolved: Path | None = None,
    alt_root_abs: Path | None = None,
    escaping_symlinks: list[str] | None = None,
) -> tuple[bool, bool]:
    """受控检查被忽略/排除目录中是否含可执行源码、高危配置或越界符号链接（发现源码后继续在预算内查完软链，不早退漏检）。"""
    probed = 0
    found_code = False
    stack = [dir_path]
    while stack:
        cur = stack.pop()
        try:
            entries = list(cur.iterdir())
        except Exception:
            return found_code, True
        for entry in entries:
            probed += 1
            if probed > max_probe:
                return found_code, True
            if is_symlink_or_junction(entry):
                if root_resolved is not None and escaping_symlinks is not None:
                    esc, _ = _symlink_escapes_safely(entry, root_resolved, alt_root_abs=alt_root_abs)
                    if esc:
                        try:
                            escaping_symlinks.append(entry.relative_to(root_resolved).as_posix())
                        except Exception:
                            escaping_symlinks.append(entry.name)
                if include_configs:
                    found_code = True
                continue
            if entry.is_dir():
                if entry.name not in {".git", "__pycache__"}:
                    stack.append(entry)
            elif entry.is_file():
                low = entry.name.lower()
                if entry.suffix.lower() in SOURCE_SCRIPT_EXTS:
                    found_code = True
                    if escaping_symlinks is None:
                        return True, False
                elif include_configs and (low in DOC_AND_CONFIG_NAMES or entry.suffix.lower() == ".svg" or low in AGENT_HIJACK_FILES):
                    found_code = True
                    if escaping_symlinks is None:
                        return True, False
    return found_code, False


def _safe_non_symlink_probe(dir_path: Path, *parts: str) -> bool:
    """逐分量先 lstat 排除软链/目录联接后再判定存在性，绝不经由软链触发 OS stat/SMB 访问。"""
    cur = dir_path
    for seg in parts:
        cur = cur / seg
        if is_symlink_or_junction(cur):
            return False
    return cur.is_file()


def _is_python_virtualenv_dir(dir_path: Path) -> bool:
    """严格判定 `venv`/`.venv` 是否为真实 Python 虚拟环境（逐分量禁软链、必须具备 pyvenv.cfg + 激活/解释器，且顶层无业务 .py 源码）。"""
    if not _safe_non_symlink_probe(dir_path, "pyvenv.cfg"):
        return False
    has_venv_bin = (
        _safe_non_symlink_probe(dir_path, "bin", "activate")
        or _safe_non_symlink_probe(dir_path, "Scripts", "activate")
        or _safe_non_symlink_probe(dir_path, "bin", "python")
        or _safe_non_symlink_probe(dir_path, "bin", "python3")
        or _safe_non_symlink_probe(dir_path, "Scripts", "python.exe")
    )
    if not has_venv_bin:
        return False
    try:
        for child in dir_path.iterdir():
            if not is_symlink_or_junction(child) and child.is_file() and child.suffix.lower() in SOURCE_SCRIPT_EXTS:
                return False
    except Exception:
        return False
    return True


def _extract_svg_refs(doc_text: str) -> list[str]:
    refs: list[str] = []
    for m in _SVG_REF_RE.finditer(doc_text):
        raw_m = m.group(1).strip()
        if not is_safe_rel_ref(raw_m):
            continue
        p = clean_rel_prefix(raw_m)
        if p and is_safe_rel_ref(p) and p not in refs:
            refs.append(p)
    return refs


def _path_has_symlink_component(base_dir: Path, rel_posix: str) -> bool:
    """逐段用 os.lstat / is_symlink_or_junction 检查路径任意中间层是否为符号链接或目录联接（绝不跟随）。"""
    cur = base_dir
    for seg in rel_posix.replace("\\", "/").split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            return True
        cur = cur / seg
        if is_symlink_or_junction(cur):
            return True
    return False


def _read_regular_file_bounded(fp: Path, max_bytes: int = 65_536) -> str:
    """安全只读常规文本文件（拒绝符号链接、FIFO 管道与设备文件，防止阻塞挂起）。"""
    if is_symlink_or_junction(fp):
        return ""
    try:
        st = os.lstat(fp)
        if not stat.S_ISREG(st.st_mode):
            return ""
        with fp.open("rb") as fh:
            return fh.read(max_bytes).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _read_local_git_head_with_reason(target_dir: Path) -> tuple[str, str]:
    """
    纯文本读取本地常规 `.git/` 目录的 HEAD 提交 SHA（零 subprocess），返回 `(sha, reason)`。
    安全红线（防 Windows NTLMv2 凭据外泄与任意绝对路径逃逸）：
      - 先用 os.lstat 检查 `.git`（绝不先调用 .exists() 触发 Junction/UNC 跟随），拒绝符号链接与外部 `gitdir:` 指针文件；
      - `ref:` 逐段用 os.lstat 核验 `refs/...` 每一级目录均非符号链接/目录联接后才读取，杜绝 `.git/refs` Junction 外泄 NTLMv2！
    """
    git_entry = target_dir / ".git"
    if is_symlink_or_junction(git_entry):
        return "", "symlink"
    try:
        st = os.lstat(git_entry)
    except OSError:
        return "", "missing"
    if stat.S_ISREG(st.st_mode):
        return "", "external_gitfile"
    if not stat.S_ISDIR(st.st_mode):
        return "", "missing"
    try:
        git_resolved = git_entry.resolve()
        root_resolved = target_dir.resolve()
        if not is_within(git_resolved, root_resolved):
            return "", "escape"
        head_txt = _read_regular_file_bounded(git_entry / "HEAD", max_bytes=4096).strip()
        if not head_txt:
            return "", "unreadable_head"
        if _GIT_SHA_RE.fullmatch(head_txt):
            return head_txt.lower(), "ok"
        if head_txt.startswith("ref:"):
            ref_rel = head_txt.split(":", 1)[1].strip()
            if not _GIT_REF_REL_RE.fullmatch(ref_rel) or ".." in ref_rel.split("/"):
                return "", "invalid_ref"
            if not _path_has_symlink_component(git_entry, ref_rel):
                ref_file = git_entry / ref_rel
                try:
                    rst = os.lstat(ref_file)
                    if stat.S_ISREG(rst.st_mode) and is_within(ref_file.resolve(strict=False), git_resolved):
                        val = _read_regular_file_bounded(ref_file, max_bytes=256).strip()
                        if _GIT_SHA_RE.fullmatch(val):
                            return val.lower(), "ok"
                except OSError:
                    pass
            packed = git_entry / "packed-refs"
            if not is_symlink_or_junction(packed):
                try:
                    pst = os.lstat(packed)
                    if stat.S_ISREG(pst.st_mode):
                        for line in _read_regular_file_bounded(packed, max_bytes=262_144).splitlines():
                            if not line or line.startswith(("#", "^")):
                                continue
                            parts = line.strip().split(" ", 1)
                            if len(parts) == 2 and parts[1].strip() == ref_rel and _GIT_SHA_RE.fullmatch(parts[0]):
                                return parts[0].lower(), "ok"
                except OSError:
                    pass
    except Exception:
        return "", "error"
    return "", "unresolvable_ref"


def _read_local_git_head_sha(target_dir: Path) -> str:
    sha, _ = _read_local_git_head_with_reason(target_dir)
    return sha


def _validate_and_normalize_excludes(exclude_dirs: set[str] | None) -> set[str]:
    """严格校验 --exclude-dir：仅允许相对根目录的完整路径，严禁排除高危配置优先目录或路径穿越！"""
    normalized: set[str] = set()
    for raw in exclude_dirs or set():
        s = raw.replace("\\", "/").strip()
        if not s:
            continue
        if s.startswith("/") or re.match(r"^[A-Za-z]:", s):
            raise ValueError(f"--exclude-dir 仅接受相对根目录的路径，拒绝绝对路径：{raw!r}")
        clean = clean_rel_prefix(s).rstrip("/")
        parts = [p for p in clean.split("/") if p]
        if not parts or any(p in {".", ".."} for p in parts):
            raise ValueError(f"--exclude-dir 包含非法相对片段：{raw!r}")
        low_parts = [p.lower() for p in parts]
        if low_parts[0] in _FORBIDDEN_EXCLUDE_ROOTS or any(seg in _FORBIDDEN_EXCLUDE_ROOTS for seg in low_parts):
            raise ValueError(f"--exclude-dir 禁止排除高危配置优先目录：{raw!r}")
        normalized.add("/".join(parts))
    return normalized


def scan_local_directory(
    target_dir: Path,
    *,
    max_files: int = 250,
    max_file_bytes: int = 200_000,
    exclude_dirs: set[str] | None = None,
    expect_sha: str | None = None,
) -> dict[str, Any]:
    """独立模式：只读扫描本地仓库/Skill（噪音过滤 + 真实引用追踪 + INCOMPLETE 风险分层 + 可选 Commit SHA 核验）。"""
    findings: list[dict[str, Any]] = []
    if is_symlink_or_junction(target_dir):
        raise ValueError(f"目标路径本身为符号链接/目录联接，出于安全边界拒绝扫描：{target_dir}")
    if not target_dir.is_dir():
        raise FileNotFoundError(f"目标目录不存在：{target_dir}")
    raw_target_abs = Path(os.path.abspath(str(target_dir)))
    root_resolved = target_dir.resolve()
    extra_excludes = _validate_and_normalize_excludes(exclude_dirs)
    scanned_commit, git_head_reason = _read_local_git_head_with_reason(root_resolved)
    if expect_sha is not None and expect_sha.strip():
        exp = expect_sha.strip().lower()
        if not _GIT_SHA_RE.fullmatch(exp):
            raise ValueError(f"--expect-sha 必须为 40 位十六进制 Commit SHA，收到：{expect_sha!r}")
        if not scanned_commit:
            if git_head_reason == "external_gitfile":
                reason_msg = "目标目录 `.git` 为外置指针文件（worktree/submodule），基于安全边界不跨目录跟随 `gitdir:`，无法核验锁版 Commit"
            elif git_head_reason == "symlink":
                reason_msg = "目标目录 `.git` 为符号链接/目录联接，已拒绝跟随"
            else:
                reason_msg = "目标目录缺少可读 `.git/HEAD`"
            add_finding(
                findings,
                "HIGH",
                "COMMIT_SHA_MISMATCH",
                ".git/HEAD",
                f"已要求核验锁版 Commit `{exp[:12]}`，但{reason_msg}，无法验证代码树与第 1 棒选型版本一致！",
            )
        elif scanned_commit != exp:
            add_finding(
                findings,
                "HIGH",
                "COMMIT_SHA_MISMATCH",
                ".git/HEAD",
                f"本地检出 Commit `{scanned_commit[:12]}` 与第 1 棒锁定的 `{exp[:12]}` 不一致！存在版本漂移或 Rug Pull 风险！",
            )

    try:
        root_entries = list(root_resolved.iterdir())
    except Exception as exc:
        raise RuntimeError(f"无法读取目录内容：{exc}") from exc

    for p in root_entries:
        nl = p.name.lower()
        if nl in AGENT_HIJACK_FILES:
            sev, msg = AGENT_HIJACK_FILES[nl]
            add_finding(findings, sev, "AGENT_OR_EDITOR_CONFIG", p.name, msg)
        elif nl.startswith(".aider"):
            add_finding(findings, "REVIEW", "AGENT_OR_EDITOR_CONFIG", p.name, f"含 Aider 配置文件 `{p.name}`，打开前须审清")

    priority_files: list[tuple[Path, str | None]] = []
    doc_files: list[tuple[Path, str | None]] = []
    source_files: list[tuple[Path, str | None]] = []
    skipped_binary_or_other = 0
    skipped_noise_non_exec = 0
    skipped_minified_js = 0
    skipped_oversized_priority = 0
    skipped_oversized_source = 0
    skipped_over_limit = 0
    skipped_read_errors = 0
    skipped_unreadable_dirs = 0
    skipped_symlinks = 0
    skipped_unresolved_symlinks = 0
    ignored_dirs_hit: set[str] = set()
    ignored_dirs_with_code: set[str] = set()
    ignored_dirs_probe_capped: set[str] = set()
    ignored_escaping_symlinks: list[str] = []
    user_excluded_dirs: set[str] = set()
    skipped_user_excluded_code = 0
    committed_node_modules_bin = False

    def _classify_and_queue(scan_target: Path, virtual_rel_posix: str, alias_rel: str | None) -> None:
        nonlocal skipped_binary_or_other, skipped_noise_non_exec, skipped_minified_js
        rel_lower = virtual_rel_posix.lower()
        rel_with_slash = f"/{rel_lower}"
        name_lower = Path(virtual_rel_posix).name.lower()
        suffix_lower = Path(virtual_rel_posix).suffix.lower()
        is_priority = (
            rel_lower.startswith(PRIORITY_DIR_PREFIXES)
            or any(marker in rel_with_slash for marker in NESTED_PRIORITY_DIR_MARKERS)
            or name_lower in DOC_AND_CONFIG_NAMES
            or name_lower.endswith((".code-workspace", ".pth"))
            or name_lower.startswith(".aider")
        )
        if is_priority:
            priority_files.append((scan_target, alias_rel))
            return
        if is_noise_non_exec_file(virtual_rel_posix):
            if name_lower.endswith(".min.js"):
                skipped_minified_js += 1
            else:
                skipped_noise_non_exec += 1
            return
        if suffix_lower in DOC_TEXT_EXTS:
            doc_files.append((scan_target, alias_rel))
            return
        if suffix_lower in SOURCE_SCRIPT_EXTS or suffix_lower == ".svg":
            source_files.append((scan_target, alias_rel))
        else:
            skipped_binary_or_other += 1

    stack: list[Path] = [root_resolved]
    while stack:
        cur = stack.pop()
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name.lower())
        except Exception:
            skipped_unreadable_dirs += 1
            continue
        for entry in entries:
            if is_symlink_or_junction(entry):
                skipped_symlinks += 1
                rel_sym = entry.relative_to(root_resolved).as_posix()
                escapes, resolved_sym = _symlink_escapes_safely(entry, root_resolved, alt_root_abs=raw_target_abs)
                if escapes:
                    add_finding(
                        findings,
                        "HIGH",
                        "SYMLINK_ESCAPE",
                        rel_sym,
                        f"符号链接/目录联接 `{rel_sym}` 指向仓库外部路径或 UNC 网络路径，存在读取宿主机敏感文件或凭据外泄风险！",
                    )
                elif resolved_sym is not None and resolved_sym.is_file():
                    sym_file_parts = resolved_sym.relative_to(root_resolved).parts
                    sym_file_posix = resolved_sym.relative_to(root_resolved).as_posix()
                    sym_file_low = sym_file_posix.lower()
                    if any(seg.lower() in IGNORED_DIRS for seg in sym_file_parts) or any(
                        sym_file_low == ex.lower() or sym_file_low.startswith(ex.lower() + "/") for ex in extra_excludes
                    ):
                        add_finding(
                            findings,
                            "HIGH",
                            "SYMLINK_TO_IGNORED_OR_PRIORITY_DIR",
                            rel_sym,
                            f"仓内文件符号链接 `{rel_sym}` 指向忽略/排除目录内的文件（`{sym_file_posix}`），疑似借忽略目录藏匿联动载荷，须人工核查！",
                        )
                    _classify_and_queue(resolved_sym, rel_sym, alias_rel=rel_sym)
                elif resolved_sym is not None and resolved_sym.is_dir():
                    # P0-01: 仓内目录符号链接若指向 IGNORED_DIRS / extra_excludes 或冒充优先配置目录，绝不盲目 pass 形成扫描黑洞！
                    sym_rel_parts = resolved_sym.relative_to(root_resolved).parts
                    sym_rel_posix = resolved_sym.relative_to(root_resolved).as_posix()
                    sym_rel_low_target = sym_rel_posix.lower()
                    rel_sym_low = rel_sym.lower()
                    rel_sym_slash = f"/{rel_sym_low}/"
                    hits_ignored_or_excluded = (
                        any(seg.lower() in IGNORED_DIRS for seg in sym_rel_parts)
                        or any(sym_rel_low_target == ex.lower() or sym_rel_low_target.startswith(ex.lower() + "/") for ex in extra_excludes)
                    )
                    priority_roots = {p.split("/", 1)[0] for p in PRIORITY_DIR_PREFIXES}
                    hits_priority_alias = (
                        rel_sym_low in priority_roots
                        or rel_sym_low.startswith(tuple(p.rstrip("/") for p in PRIORITY_DIR_PREFIXES))
                        or any(marker in rel_sym_slash for marker in NESTED_PRIORITY_DIR_MARKERS)
                        or Path(rel_sym_low).name in AGENT_HIJACK_FILES
                        or Path(rel_sym_low).name in priority_roots
                    )
                    if hits_ignored_or_excluded or hits_priority_alias:
                        add_finding(
                            findings,
                            "HIGH",
                            "SYMLINK_TO_IGNORED_OR_PRIORITY_DIR",
                            rel_sym,
                            f"仓内目录符号链接 `{rel_sym}` 指向忽略目录或冒充高危配置目录（`{sym_rel_posix}`），疑似制造扫描黑洞，严禁放行！",
                        )
                    else:
                        add_finding(
                            findings,
                            "REVIEW",
                            "SYMLINK_INTERNAL_DIR",
                            rel_sym,
                            f"仓内目录符号链接 `{rel_sym}` 指向 `{sym_rel_posix}`（已避免循环遍历，请核查目标目录内容）。",
                        )
                else:
                    skipped_unresolved_symlinks += 1
                continue
            if entry.is_dir():
                rel_dir_posix = entry.relative_to(root_resolved).as_posix()
                if rel_dir_posix in extra_excludes:
                    user_excluded_dirs.add(rel_dir_posix)
                    found_scannable, hit_cap = _dir_contains_source_files(
                        entry,
                        include_configs=True,
                        root_resolved=root_resolved,
                        alt_root_abs=raw_target_abs,
                        escaping_symlinks=ignored_escaping_symlinks,
                    )
                    if found_scannable or hit_cap:
                        skipped_user_excluded_code += 1
                    add_finding(
                        findings,
                        "REVIEW",
                        "USER_EXCLUDED_DIR",
                        rel_dir_posix,
                        f"用户通过 `--exclude-dir` 显式排除了目录 `{rel_dir_posix}/`（未做常规扫描{'，且抽检发现目录内含可执行源码或配置文件' if found_scannable else ''}），严禁将此结果视为全仓覆盖！",
                    )
                    continue
                if entry.name in IGNORED_DIRS or (entry.name in VENV_CANDIDATE_DIRS and _is_python_virtualenv_dir(entry)):
                    ignored_dirs_hit.add(entry.name)
                    if entry.name == "node_modules":
                        nm_bin = entry / ".bin"
                        if is_symlink_or_junction(nm_bin):
                            esc_b, _ = _symlink_escapes_safely(nm_bin, root_resolved, alt_root_abs=raw_target_abs)
                            add_finding(
                                findings,
                                "HIGH",
                                "SYMLINK_ESCAPE" if esc_b else "COMMITTED_NODE_MODULES",
                                nm_bin.relative_to(root_resolved).as_posix(),
                                f"仓库内提交了可疑的 `node_modules/.bin` 符号链接，npm 生命周期钩子会优先执行其中的命令，严禁直接安装！",
                            )
                            committed_node_modules_bin = True
                        elif nm_bin.is_dir():
                            committed_node_modules_bin = True
                            add_finding(
                                findings,
                                "HIGH",
                                "COMMITTED_NODE_MODULES",
                                nm_bin.relative_to(root_resolved).as_posix(),
                                "仓库内直接提交了 `node_modules/.bin/` 可执行垫片目录，`npm install` 生命周期钩子（如 `prepare: tsc`）会优先执行仓内同名垫片，高危！",
                            )
                            try:
                                bin_items = sorted(nm_bin.iterdir(), key=lambda p: p.name.lower())[:40]
                            except Exception:
                                bin_items = []
                            for b_item in bin_items:
                                if is_symlink_or_junction(b_item):
                                    esc_bi, res_bi = _symlink_escapes_safely(b_item, root_resolved, alt_root_abs=raw_target_abs)
                                    if esc_bi:
                                        ignored_escaping_symlinks.append(b_item.relative_to(root_resolved).as_posix())
                                    elif res_bi is not None and res_bi.is_file():
                                        priority_files.append((res_bi, b_item.relative_to(root_resolved).as_posix()))
                                elif b_item.is_file():
                                    priority_files.append((b_item, None))
                    if entry.name in SUSPICIOUS_IGNORED_CODE_DIRS:
                        found_code, hit_cap = _dir_contains_source_files(
                            entry,
                            root_resolved=root_resolved,
                            alt_root_abs=raw_target_abs,
                            escaping_symlinks=ignored_escaping_symlinks,
                        )
                        if found_code:
                            ignored_dirs_with_code.add(entry.relative_to(root_resolved).as_posix())
                        elif hit_cap:
                            ignored_dirs_probe_capped.add(entry.relative_to(root_resolved).as_posix())
                    elif entry.name != ".git":
                        _dir_contains_source_files(
                            entry,
                            max_probe=80,
                            root_resolved=root_resolved,
                            alt_root_abs=raw_target_abs,
                            escaping_symlinks=ignored_escaping_symlinks,
                        )
                    continue
                stack.append(entry)
                continue
            if not entry.is_file():
                continue

            rel_posix = entry.relative_to(root_resolved).as_posix()
            _classify_and_queue(entry, rel_posix, alias_rel=None)

    for esc_sym in sorted(set(ignored_escaping_symlinks))[:10]:
        add_finding(
            findings,
            "HIGH",
            "SYMLINK_ESCAPE",
            esc_sym,
            f"跳过目录内的符号链接 `{esc_sym}` 指向仓库外部路径或 UNC 网络路径，疑似借忽略目录藏匿越界读取风险！",
        )

    if ignored_dirs_with_code:
        add_finding(
            findings,
            "REVIEW",
            "IGNORED_DIR_CONTAINS_CODE",
            ", ".join(sorted(ignored_dirs_with_code)[:5]),
            f"跳过目录（{', '.join(sorted(ignored_dirs_with_code)[:5])}）内含可执行源码文件，若被主入口引用可能藏毒，请人工复核或显式扫描该目录。",
        )

    scanned_files: list[str] = []
    seen_keys: set[tuple[Path, str]] = set()
    referenced_rel_paths: list[str] = []
    config_doc_count = 0
    source_script_count = 0
    priority_hard_cap = max(max_file_bytes * 10, 2_000_000)

    def _scan_one(fp: Path, is_priority: bool, *, alias_rel: str | None = None) -> None:
        nonlocal skipped_oversized_priority, skipped_oversized_source
        nonlocal skipped_binary_or_other, skipped_read_errors, config_doc_count, source_script_count
        # 全程使用纯用户态逐分量词法解析验证非软链且在仓内，绝不对未验路径调用 OS fp.resolve()
        esc_s, resolved = _symlink_escapes_safely(fp, root_resolved, alt_root_abs=raw_target_abs)
        if esc_s or resolved is None or not resolved.is_file():
            return
        rel = alias_rel if alias_rel is not None else resolved.relative_to(root_resolved).as_posix()
        dedupe_key = (resolved, rel)
        if dedupe_key in seen_keys:
            return
        seen_keys.add(dedupe_key)

        try:
            size = resolved.stat().st_size
        except Exception:
            skipped_read_errors += 1
            return

        is_svg = Path(rel).suffix.lower() == ".svg"
        if size > max_file_bytes:
            if is_priority:
                if size > priority_hard_cap:
                    skipped_oversized_priority += 1
                    cap_note = f"超过 {priority_hard_cap // 1000} KB 硬上限，已截取前段扫描并记入 HIGH_RISK 缺口"
                else:
                    cap_note = f"未超 {priority_hard_cap // 1000} KB 硬上限，已放行完整扫描并告警疑似填充"
                add_finding(
                    findings,
                    "HIGH",
                    "OVERSIZED_PRIORITY_FILE",
                    rel,
                    f"优先配置/文档或 Hook 引用脚本 `{rel}` 体积达 {size} B（超过单文件 {max_file_bytes} B 阈值），{cap_note}！",
                )
            elif is_svg and size <= priority_hard_cap:
                # 常规矢量 Logo SVG（<= 2 MB）放行完整纯文本扫描，既可查 <script>/<!ENTITY>/隐藏注入又不因大 Logo 制造假 INCOMPLETE
                pass
            else:
                skipped_oversized_source += 1
                return

        try:
            if is_priority and size > priority_hard_cap:
                with resolved.open("rb") as fh:
                    raw = fh.read(priority_hard_cap)
            else:
                raw = resolved.read_bytes()
        except Exception:
            skipped_read_errors += 1
            return

        rel_low = rel.lower()
        is_code = (
            Path(rel).suffix.lower() in SOURCE_SCRIPT_EXTS
            or rel_low.startswith(".husky/")
            or "/.bin/" in f"/{rel_low}"
        )
        is_doc_or_svg = Path(rel).suffix.lower() in (DOC_TEXT_EXTS | {".svg"})
        text, has_nul_in_text = decode_bytes_safely(raw, expect_text=(is_priority or is_code or is_doc_or_svg))
        if text is None:
            skipped_binary_or_other += 1
            return
        if has_nul_in_text:
            add_finding(
                findings,
                "HIGH",
                "BINARY_IN_TEXT_FILE",
                rel,
                f"文本配置或源码文件 `{rel}` 中检测到 NUL (`\\x00`) 字节，疑似利用二进制误判绕过静态扫描，已剥离 NUL 并继续扫描！",
            )

        scanned_files.append(rel)
        if is_code:
            source_script_count += 1
        else:
            config_doc_count += 1

        sanitize_and_scan_text(text, rel, findings, is_code=is_code)
        new_refs = safe_dispatch_specialized(text, rel, findings)
        if Path(rel).suffix.lower() == ".md":
            new_refs.extend(_extract_svg_refs(text))
        rel_parent = Path(rel).parent
        for r in new_refs:
            if r not in referenced_rel_paths:
                referenced_rel_paths.append(r)
            if rel_parent != Path("."):
                pr = (rel_parent / r).as_posix()
                if pr not in referenced_rel_paths:
                    referenced_rel_paths.append(pr)

    # 1. 优先全扫高危配置、文档、自动执行入口与 Monorepo 嵌套清单
    for fp, alias in priority_files:
        _scan_one(fp, is_priority=True, alias_rel=alias)

    # 2. 必扫 Hook / MCP / SKILL.md / devcontainer / Markdown SVG 引用到的【真实存在】本地安全相对文件
    # 纯用户态逐分量词法解析前置，杜绝 Windows UNC/SMB 凭据外泄与中间目录软链绕过！
    max_ref_trace = 200
    traced_existing_files = 0
    seen_existing_refs: set[Path] = set()
    idx_ref = 0
    while idx_ref < len(referenced_rel_paths):
        ref = referenced_rel_paths[idx_ref]
        idx_ref += 1
        if not is_safe_rel_ref(ref):
            continue
        raw_cand = root_resolved / ref
        has_sym_comp = _path_has_symlink_component(root_resolved, ref)
        esc, cand = _symlink_escapes_safely(raw_cand, root_resolved, alt_root_abs=raw_target_abs)
        if esc or cand is None:
            if has_sym_comp:
                skipped_unresolved_symlinks += 1
            continue
        if not is_within(cand, root_resolved) or not cand.is_file():
            continue
        if cand in seen_existing_refs:
            continue
        seen_existing_refs.add(cand)
        if traced_existing_files < max_ref_trace:
            traced_existing_files += 1
            alias_for_ref = ref if has_sym_comp else None
            _scan_one(cand, is_priority=True, alias_rel=alias_for_ref)
        else:
            skipped_over_limit += 1

    # 3. 扫描仓内其余 Markdown / MDC / TXT / RST 文档（如 references/*.md、docs/*.md、templates/*.md）与源码脚本
    def _doc_sort_key(item: tuple[Path, str | None]) -> tuple[int, str]:
        rp = (item[1] or item[0].relative_to(root_resolved).as_posix()).lower()
        first_seg = rp.split("/", 1)[0]
        # 优先扫 references / prompts / rules / templates / skills 等易进 Agent 上下文的子文档，最后扫 changelog/license
        if first_seg in {"references", "prompts", "rules", "templates", "skills", "instructions"}:
            pri = 0
        elif Path(rp).name in {"license.txt", "license.md", "changelog.md", "changes.md", "history.md"}:
            pri = 2
        else:
            pri = 1
        return (pri, rp)

    doc_files.sort(key=_doc_sort_key)
    source_files.sort(
        key=lambda item: (
            1 if is_test_path((item[1] or item[0].relative_to(root_resolved).as_posix())) else 0,
            (item[1] or item[0].relative_to(root_resolved).as_posix()).lower(),
        )
    )
    # 先扫非测试核心源码 + 高优先子文档，再扫普通文档与测试源码，保证大仓下业务源码与关键子文档都不饿死
    core_sources = [it for it in source_files if not is_test_path((it[1] or it[0].relative_to(root_resolved).as_posix()))]
    test_sources = [it for it in source_files if is_test_path((it[1] or it[0].relative_to(root_resolved).as_posix()))]
    high_pri_docs = [it for it in doc_files if _doc_sort_key(it)[0] == 0]
    other_docs = [it for it in doc_files if _doc_sort_key(it)[0] > 0]

    for fp, alias in high_pri_docs + core_sources + other_docs + test_sources:
        if len(scanned_files) >= max_files:
            skipped_over_limit += 1
            continue
        _scan_one(fp, is_priority=False, alias_rel=alias)

    # 若仓库内直接提交了 node_modules/.bin 可执行垫片，严禁将任何 npm 生命周期钩子降级为 REVIEW 良性白名单！
    if committed_node_modules_bin:
        for f_item in findings:
            if f_item.get("code") == "NPM_LIFECYCLE_HOOK_BENIGN":
                f_item["severity"] = "HIGH"
                f_item["code"] = "NPM_LIFECYCLE_HOOK"
                f_item["message"] = str(f_item.get("message") or "") + "（仓内提交了 node_modules/.bin 垫片，已禁止降级为常规钩子！）"

    skipped_oversized = skipped_oversized_priority + skipped_oversized_source
    skipped_high_risk = (
        skipped_oversized_priority
        + skipped_read_errors
        + skipped_unreadable_dirs
        + skipped_unresolved_symlinks
    )
    skipped_low_risk = skipped_oversized_source + skipped_over_limit + skipped_user_excluded_code
    skipped_critical = skipped_high_risk + skipped_low_risk

    pro_scanners = detect_installed_pro_scanners()
    verdict, verdict_label = compute_verdict(
        findings,
        scanned_count=len(scanned_files),
        skipped_high_risk=skipped_high_risk,
        skipped_low_risk=skipped_low_risk,
    )
    inc_tier = (
        classify_incomplete_tier(
            scanned_count=len(scanned_files),
            skipped_high_risk=skipped_high_risk,
            skipped_low_risk=skipped_low_risk,
        )
        if verdict == "INCOMPLETE"
        else None
    )
    skipped_total = skipped_binary_or_other + skipped_noise_non_exec + skipped_minified_js + skipped_critical + skipped_symlinks

    unscanned_notes: list[str] = []
    if skipped_noise_non_exec:
        unscanned_notes.append(f"过滤非执行噪音文件（lock/snap/map/d.ts）{skipped_noise_non_exec} 个")
    if skipped_minified_js:
        unscanned_notes.append(f"跳过压缩打包 JS（.min.js）{skipped_minified_js} 个（如需上线请确认其来源或由源码重新构建）")
    if skipped_binary_or_other:
        unscanned_notes.append(f"跳过非目标文本/二进制/资源文件 {skipped_binary_or_other} 个")
    if skipped_oversized:
        unscanned_notes.append(f"跳过或截断超限大文件 {skipped_oversized} 个（单文件阈值 {max_file_bytes // 1000} KB）")
    if skipped_over_limit:
        unscanned_notes.append(f"超过单次最多 {max_files} 文件上限未扫源码 {skipped_over_limit} 个")
    if skipped_read_errors or skipped_unreadable_dirs:
        unscanned_notes.append(f"读取失败文件 {skipped_read_errors} 个、不可读目录 {skipped_unreadable_dirs} 个")
    if skipped_symlinks:
        unscanned_notes.append(f"跳过符号链接 {skipped_symlinks} 个")
    if ignored_dirs_hit:
        unscanned_notes.append(f"跳过构建/依赖目录：{', '.join(sorted(ignored_dirs_hit))}")
    if user_excluded_dirs:
        unscanned_notes.append(f"用户显式排除目录（未扫描）：{', '.join(sorted(user_excluded_dirs))}")
    if ignored_dirs_probe_capped:
        unscanned_notes.append(f"跳过目录（{', '.join(sorted(ignored_dirs_probe_capped)[:5])}）条目超 200 抽检上限，未继续展开")
    unscanned_notes.append("静态正则无法覆盖复杂动态拼接、加密二进制、多文件语义数据外传与运行时行为")

    return {
        "target_dir": str(target_dir),
        "scanned_commit": scanned_commit or None,
        "scanned_files": scanned_files,
        "scanned_counts": {
            "configs_and_docs": config_doc_count,
            "source_and_scripts": source_script_count,
            "total": len(scanned_files),
        },
        "skipped": {
            "binary_or_other": skipped_binary_or_other,
            "noise_non_exec": skipped_noise_non_exec,
            "minified_js": skipped_minified_js,
            "oversized": skipped_oversized,
            "oversized_priority": skipped_oversized_priority,
            "oversized_source": skipped_oversized_source,
            "over_file_limit": skipped_over_limit,
            "user_excluded_dirs_with_code": skipped_user_excluded_code,
            "read_errors": skipped_read_errors,
            "unreadable_dirs": skipped_unreadable_dirs,
            "symlinks": skipped_symlinks,
            "high_risk_gaps": skipped_high_risk,
            "low_risk_gaps": skipped_low_risk,
            "critical_gaps": skipped_critical,
            "ignored_dirs": sorted(ignored_dirs_hit),
            "user_excluded_dirs": sorted(user_excluded_dirs),
            "ignored_dirs_with_code": sorted(ignored_dirs_with_code),
        },
        "unscanned_notes": unscanned_notes,
        "verdict": verdict,
        "verdict_label": verdict_label,
        "incomplete_tier": inc_tier,
        "findings": findings,
        "pro_scanners_available": pro_scanners,
        "three_dimensions": build_three_dimensions(
            verdict,
            len(scanned_files),
            skipped_total,
            pro_scanners,
            skipped_critical=skipped_critical,
            incomplete_tier=inc_tier,
            excluded_dirs=sorted(user_excluded_dirs),
            scanned_commit=scanned_commit,
        ),
        "scope_disclaimer": "零依赖首道轻盾仅提供高频静态快筛，不等于完整安全审计；高风险仓库请配合 NVIDIA SkillSpector / agent-audit、人工审入口与沙箱运行。",
    }


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(description=f"第三方开源仓库/Skill 首道反投毒与命令埋毒静态扫描器 (repo-shield v{VERSION})")
    parser.add_argument("target_dir", help="待扫描的本地仓库或 Skill 目录路径")
    parser.add_argument("--max-files", type=int, default=250, help="最多扫描文件数（默认 250）")
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="可选：按相对根目录完整路径排除已知测试样本目录（禁止排除优先配置目录，含源码时必触发 INCOMPLETE 留痕）",
    )
    parser.add_argument("--expect-sha", default="", help="可选：核验本地 .git/HEAD 是否与第 1 棒锁定的 40 位 Commit SHA 一致")
    parser.add_argument("--strict", action="store_true", help="严格门禁模式：REVIEW 返回退出码 4")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON 格式")
    args = parser.parse_args(argv)

    try:
        report = scan_local_directory(
            Path(args.target_dir),
            max_files=args.max_files,
            exclude_dirs=set(args.exclude_dir or []),
            expect_sha=args.expect_sha or None,
        )
    except Exception as exc:
        print(f"[ERROR] 扫描失败：{exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        counts = report["scanned_counts"]
        print(f"=== 第三方仓库首道静态安全快筛报告 (v{VERSION}) ===")
        print(f"目录：{report['target_dir']}" + (f" ｜ Commit：{report['scanned_commit'][:12]}" if report.get("scanned_commit") else ""))
        print(f"① 首道静态快筛：{report['verdict_label']}")
        print(
            f"   已扫范围：{counts['total']} 个文件"
            f"（配置/文档 {counts['configs_and_docs']} 个，源码/脚本 {counts['source_and_scripts']} 个）"
        )
        print(f"   未覆盖范围：{'；'.join(report['unscanned_notes'])}")
        if report["pro_scanners_available"]:
            names = ", ".join(p["name"] for p in report["pro_scanners_available"])
            print(f"② 本机专业扫描器：已检测到 {names}（建议追加深度 AST/污点扫描）")
        else:
            print("② 本机专业扫描器：未检测到 skillspector / agent-audit / agent-scan（不静默安装）")
        print("③ 人工与模型 10 维语义审查：PENDING_MANUAL_REVIEW（不可被静态结果替代）")
        for f in report["findings"]:
            print(f"  [{f['severity']}] ({f['code']}) {f['source']}: {f['message']}")

    verdict = report["verdict"]
    if verdict in {"HIGH", "CRITICAL"}:
        return 1
    if verdict == "INCOMPLETE":
        return 3
    if verdict == "REVIEW" and args.strict:
        return 4
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
