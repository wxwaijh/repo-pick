#!/usr/bin/env python3
"""
repo_safety.py — repo-shield v2.1.0 第三方开源仓库 / Skill 首道静态安全排雷主调度器（纯标准库）。

架构分层：
  - safety_rules.py   : 规则表、Unicode 隐形字符清洗、JSONC 解析、动态 Nonce 围栏与工具函数
  - safety_configs.py : package.json / .claude / .mcp / .vscode / devcontainer / setup.py AST /
                        pyproject / Makefile / Justfile / .pre-commit / .gitmodules / .svg 专用扫描器
  - safety_scanner.py : 文本与源码多维脱毒扫描、AST 执行汇判定、外连域名提取与结论计算
  - safety_fs.py      : 文件系统安全边界、逐段 lstat 物理目录栈防软链/UNC 逃逸与 .git/HEAD 核验
  - repo_safety.py    : 本地受控目录遍历（支持 --only-files 拆件定向快扫）与 CLI 入口
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import unicodedata
from pathlib import Path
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
import safety_fs  # noqa: E402
from safety_fs import (  # noqa: E402
    _FORBIDDEN_EXCLUDE_ROOTS,
    _GIT_REF_REL_RE,
    _GIT_SHA_RE,
    _SVG_REF_RE,
    _dir_contains_source_files,
    _extract_svg_refs,
    _is_python_virtualenv_dir,
    _path_has_symlink_component,
    _read_local_git_head_sha,
    _read_local_git_head_with_reason,
    _read_regular_file_bounded,
    _safe_non_symlink_probe,
    _symlink_escapes_safely,
    _validate_and_normalize_excludes,
    _validate_and_normalize_only_files,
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
from safety_scanner import (  # noqa: E402
    _py_file_has_real_exec_sink,
    build_three_dimensions,
    classify_incomplete_tier,
    compute_verdict,
    detect_installed_pro_scanners,
    extract_outbound_domains,
    sanitize_and_scan_text,
    scan_remote_repo_artifacts,
)

__all__ = [
    "VERSION",
    "AGENT_HIJACK_FILES",
    "make_dynamic_fence_pair",
    "escape_untrusted_fence_markers",
    "extract_script_refs",
    "extract_outbound_domains",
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


def _symlink_escapes_safely(
    link_path: Path,
    root_resolved: Path,
    *,
    max_hops: int = 16,
    alt_root_abs: Path | None = None,
) -> tuple[bool, Path | None]:
    return safety_fs._symlink_escapes_safely(
        link_path,
        root_resolved,
        max_hops=max_hops,
        alt_root_abs=alt_root_abs,
        is_sym_fn=is_symlink_or_junction,
    )


def scan_local_directory(
    target_dir: Path,
    *,
    max_files: int = 250,
    max_file_bytes: int = 200_000,
    exclude_dirs: set[str] | None = None,
    expect_sha: str | None = None,
    only_files: list[str] | set[str] | None = None,
) -> dict[str, Any]:
    """独立模式：只读扫描本地仓库/Skill（噪音过滤 + 真实引用追踪 + INCOMPLETE 风险分层 + 可选 Commit SHA 核验 + 可选 --only-files 定向拆件快扫）。"""
    findings: list[dict[str, Any]] = []
    if is_symlink_or_junction(target_dir):
        raise ValueError(f"目标路径本身为符号链接/目录联接，出于安全边界拒绝扫描：{target_dir}")
    if not target_dir.is_dir():
        raise FileNotFoundError(f"目标目录不存在：{target_dir}")
    raw_target_abs = Path(os.path.abspath(str(target_dir)))
    root_resolved = target_dir.resolve()
    extra_excludes = _validate_and_normalize_excludes(exclude_dirs)
    scoped_only_files = _validate_and_normalize_only_files(only_files)
    outbound_domains_map: dict[str, int] = {}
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
        real_low = resolved.relative_to(root_resolved).as_posix().lower() if is_within(resolved, root_resolved) else resolved.name.lower()
        is_code = (
            Path(rel).suffix.lower() in SOURCE_SCRIPT_EXTS
            or resolved.suffix.lower() in SOURCE_SCRIPT_EXTS
            or rel_low.startswith(".husky/")
            or real_low.startswith(".husky/")
            or "/.bin/" in f"/{rel_low}"
            or "/.bin/" in f"/{real_low}"
        )
        is_doc_or_svg = (
            Path(rel).suffix.lower() in (DOC_TEXT_EXTS | {".svg"})
            or resolved.suffix.lower() in (DOC_TEXT_EXTS | {".svg"})
        )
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

        cleaned_text = sanitize_and_scan_text(text, rel, findings, is_code=is_code)
        if is_code or Path(rel).suffix.lower() in {".json", ".toml", ".yaml", ".yml", ".sh", ".ps1"}:
            seen_doms_in_file: set[str] = set()
            for dom in extract_outbound_domains(text) + extract_outbound_domains(cleaned_text):
                if dom not in seen_doms_in_file:
                    seen_doms_in_file.add(dom)
                    outbound_domains_map[dom] = outbound_domains_map.get(dom, 0) + 1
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

    # 3. 扫描仓内其余文档与源码脚本（若启用 --only-files 定向拆件模式，仅精准扫目标文件，避免大仓无关源码触发上限截断）
    scoped_other_omitted = 0
    if scoped_only_files:
        for req_rel in scoped_only_files:
            raw_cand = root_resolved / req_rel
            has_sym_comp = _path_has_symlink_component(root_resolved, req_rel)
            esc, cand = _symlink_escapes_safely(raw_cand, root_resolved, alt_root_abs=raw_target_abs)
            if esc or cand is None:
                skipped_unresolved_symlinks += 1
                add_finding(
                    findings,
                    "HIGH",
                    "SYMLINK_ESCAPE_OUTSIDE_REPO",
                    req_rel,
                    f"--only-files 指定的 `{req_rel}` 指向仓库外或无法安全解析的符号链接，已拒绝读取！",
                )
                continue
            if not is_within(cand, root_resolved) or not cand.is_file():
                skipped_read_errors += 1
                continue
            _scan_one(cand, is_priority=False, alias_rel=(req_rel if has_sym_comp else None))
        scoped_set = set(scoped_only_files)
        scoped_other_omitted = sum(
            1
            for fp, alias in (doc_files + source_files)
            if (alias or fp.relative_to(root_resolved).as_posix()) not in scoped_set
        )
    else:
        def _doc_sort_key(item: tuple[Path, str | None]) -> tuple[int, str]:
            rp = (item[1] or item[0].relative_to(root_resolved).as_posix()).lower()
            first_seg = rp.split("/", 1)[0]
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
    if scoped_only_files:
        unscanned_notes.append(
            f"本次为 --only-files 拆件定向模式（已全扫高危配置 + 指定 {len(scoped_only_files)} 个目标文件；仓内其余约 {scoped_other_omitted} 个无关文件未纳入本次拆件范围）"
        )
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

    outbound_domains = [
        {"domain": dom, "files_count": cnt}
        for dom, cnt in sorted(outbound_domains_map.items(), key=lambda kv: (-kv[1], kv[0]))[:30]
    ]

    return {
        "target_dir": str(target_dir),
        "scan_mode": "only_files" if scoped_only_files else "full",
        "only_files": scoped_only_files,
        "scanned_commit": scanned_commit or None,
        "outbound_domains": outbound_domains,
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


def _safe_term_line(text: str) -> str:
    """严格剥离终端 CSI/OSC ANSI 逃逸序列、C0/C1 及 Unicode Cf/Zl/Zp 控制符（绝不吞噬后续正常中文告警）。"""
    out: list[str] = []
    i = 0
    s = str(text or "")
    n = len(s)
    while i < n:
        ch = s[i]
        o = ord(ch)
        if ch == "\x1b" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "[":  # CSI: ESC [ [0x20-0x3F]* [0x40-0x7E]
                j = i + 2
                while j < n and 0x20 <= ord(s[j]) <= 0x3F and (j - i) < 64:
                    j += 1
                if j < n and 0x40 <= ord(s[j]) <= 0x7E:
                    i = j + 1
                else:
                    i = j
                continue
            if nxt == "]":  # OSC: ESC ] ... (BEL \x07 | ST \x1b\\ | \x9c)
                j = i + 2
                while j < n and (j - i) < 256:
                    if s[j] == "\x07" or s[j] == "\x9c":
                        j += 1
                        break
                    if s[j] == "\x1b" and j + 1 < n and s[j + 1] == "\\":
                        j += 2
                        break
                    if s[j] in "\r\n":
                        break
                    j += 1
                i = j
                continue
            i += 1
            continue
        if o < 0x20 or 0x7F <= o <= 0x9F or unicodedata.category(ch) in {"Cf", "Zl", "Zp"}:
            out.append(" ")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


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
    parser.add_argument(
        "--only-files",
        action="append",
        default=[],
        help="可选：拆件定向快扫模式（逗号分隔或重复传仓内相对路径）；仍强制全扫高危配置，仅对指定源码快筛避免大仓截断",
    )
    parser.add_argument("--strict", action="store_true", help="严格门禁模式：REVIEW 返回退出码 4")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON 格式")
    args = parser.parse_args(argv)

    try:
        report = scan_local_directory(
            Path(args.target_dir),
            max_files=args.max_files,
            exclude_dirs=set(args.exclude_dir or []),
            expect_sha=args.expect_sha or None,
            only_files=list(args.only_files or []),
        )
    except Exception as exc:
        print(f"[ERROR] 扫描失败：{_safe_term_line(str(exc))}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        counts = report["scanned_counts"]
        print(f"=== 第三方仓库首道静态安全快筛报告 (v{VERSION}) ===")
        print(f"目录：{_safe_term_line(report['target_dir'])}" + (f" ｜ Commit：{report['scanned_commit'][:12]}" if report.get("scanned_commit") else ""))
        print(f"① 首道静态快筛：{report['verdict_label']}")
        print(
            f"   已扫范围：{counts['total']} 个文件"
            f"（配置/文档 {counts['configs_and_docs']} 个，源码/脚本 {counts['source_and_scripts']} 个）"
        )
        print(f"   未覆盖范围：{_safe_term_line('；'.join(report['unscanned_notes']))}")
        if report.get("outbound_domains"):
            dom_preview = ", ".join(f"{_safe_term_line(d['domain'])}({d['files_count']})" for d in report["outbound_domains"][:8])
            print(f"   外连域名汇总（供第 4 维审查）：{dom_preview}")
        if report["pro_scanners_available"]:
            names = ", ".join(p["name"] for p in report["pro_scanners_available"])
            print(f"② 本机专业扫描器：已检测到 {names}（建议追加深度 AST/污点扫描）")
        else:
            print("② 本机专业扫描器：未安装（按需自选，绝不静默装包）")
        print("③ 人工与模型 10 维语义审查：PENDING_MANUAL_REVIEW（不可被静态结果替代）")
        for f in report["findings"]:
            print(f"  [{f['severity']}] ({f['code']}) {_safe_term_line(f['source'])}: {_safe_term_line(f['message'])}")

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
