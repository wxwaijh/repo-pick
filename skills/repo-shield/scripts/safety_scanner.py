#!/usr/bin/env python3
"""
safety_scanner.py — repo-shield v2.1.0 文本/源码脱毒扫描、AST 执行汇判定、外连域名提取与结论计算（纯标准库）。
"""

from __future__ import annotations

import ast
import re
import shutil
import urllib.parse
from pathlib import Path
from typing import Any

from safety_configs import safe_dispatch_specialized
from safety_rules import (
    AGENT_HIJACK_FILES,
    CODE_LEVEL_PATTERNS,
    HTML_COMMENT_RE,
    PROMPT_AND_CMD_PATTERNS,
    PROMPT_INJECTION_PATTERNS,
    SEVERITY_RANK,
    SHELL_CMD_CODES,
    SOURCE_SCRIPT_EXTS,
    add_finding,
    escape_untrusted_fence_markers,
    is_test_path,
    match_prompt_and_cmd,
    normalize_for_match,
    python_code_lines_without_strings_or_comments,
    strip_invisible_and_detect,
)

_URL_AUTHORITY_RE = re.compile(
    r"""(?:https?://|(?<=["'(])//)([^\s"'`<>\\|&{}(),;?#$]{1,260})""",
    re.I,
)
_NUMERIC_OR_HEX_IP_RE = re.compile(r"^(?:\d{7,10}|0x[0-9a-f]{6,8})$", re.I)
_BENIGN_PLACEHOLDER_DOMAINS = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "example.com",
        "www.example.com",
        "example.org",
        "example.net",
        "www.w3.org",
        "w3.org",
        "schemas.openxmlformats.org",
        "json-schema.org",
        "spdx.org",
    }
)


def extract_outbound_domains(text: str, *, max_domains: int = 50) -> list[str]:
    """静态提取源码/配置中出现的外部 HTTP(S) 与引号内协议相对主机（按末位 @ 拆 userinfo，支持 IPv6/数字IP，避开单行注释）。"""
    if not text or ("http" not in text.lower() and "//" not in text):
        return []
    found: list[str] = []
    seen: set[str] = set()
    for m in _URL_AUTHORITY_RE.finditer(text):
        raw_auth = m.group(1).split("/", 1)[0]
        if not raw_auth:
            continue
        # RFC 3986 / WHATWG：按最后一个 @ 切分真实主机
        host_port = raw_auth.rsplit("@", 1)[-1]
        if host_port.startswith("["):
            end_b = host_port.find("]")
            if end_b <= 1:
                continue
            host = host_port[: end_b + 1].lower()
            is_ip_literal = True
        else:
            host = host_port.split(":", 1)[0].strip(".").lower()
            is_ip_literal = bool(_NUMERIC_OR_HEX_IP_RE.fullmatch(host))
        if not host or len(host) > 120 or host in _BENIGN_PLACEHOLDER_DOMAINS:
            continue
        if not is_ip_literal:
            if "." not in host or not re.fullmatch(r"[a-z0-9][a-z0-9._-]*[a-z0-9]", host):
                continue
            if host.endswith((".local", ".localhost", ".example", ".invalid", ".test")):
                continue
        if host not in seen:
            seen.add(host)
            found.append(host)
            if len(found) >= max_domains:
                break
    return found


_OS_EXEC_ATTRS = frozenset({"system", "popen", "startfile"})
_SUBPROC_EXEC_ATTRS = frozenset({"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"})
_ASYNCIO_EXEC_ATTRS = frozenset({"create_subprocess_shell", "create_subprocess_exec"})
_RISKY_DYN_MODS = frozenset({"runpy", "ctypes", "pickle", "marshal", "multiprocessing", "timeit", "cProfile", "profile", "pdb", "code", "distutils", "pydoc", "_posixsubprocess", "importlib"})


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

