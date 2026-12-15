#!/usr/bin/env python3
"""
scout_inspect.py — repo-pick v2.1.0 单仓 Commit SHA 锁版测绘、入口发现与微闭包拉取编排（纯标准库）。
"""

from __future__ import annotations

import datetime as dt
import json
import re
import urllib.parse
from pathlib import Path
from typing import Any

import code_coupling
from github_client import (
    COMMIT_SHA_RE,
    GITHUB_API_BASE,
    cache_repo_meta,
    fetch_decoded_content,
    fetch_raw_text,
    fetch_recursive_tree,
    github_get_json,
    read_cached_repo_meta,
    resolve_tag_commit_sha,
    validate_owner_repo,
)
from pick_guard import (
    IGNORED_CACHE_DIRS,
    SAFE_PATH_RE,
    SOURCE_SCRIPT_EXTS,
    clean_rel_prefix,
    is_noise_non_exec_file,
)
from scout_analyze import (
    DEFAULT_MONOREPO_PARENT_DIRS,
    ENTRY_FILE_RE,
    MAX_REMOTE_ENTRY_SAMPLES,
    _extract_workspace_entries_from_pkg,
    _extract_workspace_entries_from_pnpm,
    analyze_inspection_payload,
)

MAX_MONOREPO_SUBPACKAGES = 12
MAX_WORKSPACE_PARENTS = 8
DEFAULT_MAX_CLOSURE_FILES = 12

ROOT_MANIFEST_FILES = (
    "package.json",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "go.mod",
    "Cargo.toml",
    "composer.json",
    "pnpm-workspace.yaml",
    "tsconfig.json",
    "jsconfig.json",
    "Makefile",
    "GNUmakefile",
    "Justfile",
    "SKILL.md",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
)
SUBPKG_PROBE_FILES = ("package.json", "pyproject.toml", "setup.py", "SKILL.md", "tsconfig.json")
SOURCE_DRILL_DIRS = ("src", "lib", "app", "core", "components")
SECONDARY_SCRIPT_DIRS = ("scripts",)
NOTABLE_DRILL_DIRS = (".claude", ".husky", ".devcontainer", ".vscode", ".cursor")


def _is_safe_entry_path(path_s: str) -> bool:
    clean = clean_rel_prefix(path_s)
    if not clean or "\n" in clean or "\r" in clean or "\x00" in clean or "```" in clean or ".." in clean.split("/"):
        return False
    return bool(SAFE_PATH_RE.fullmatch(clean))


def _missing_explicit_entry_closure(entry_path: str, reason: str) -> dict[str, Any]:
    clean = clean_rel_prefix(entry_path)
    return {
        "entry": clean,
        "status": "UNKNOWN",
        "heuristic_level": "UNKNOWN",
        "heuristic_label": f"⚪ {reason}（严禁静默替换为其他入口）",
        "total_files": 0,
        "total_lines": 0,
        "closure_files": [],
        "external_deps": [],
        "unresolved_internal": [],
        "unfetched_internal": [clean] if clean else [],
        "parent_init_notes": [],
        "has_dynamic_import": False,
        "truncated": False,
        "entry_api_surface": [],
    }


def _extract_pkg_json_entries(pkg_text: str, repo_index: dict[str, Any]) -> tuple[list[str], list[str]]:
    """返回 (library_entries, bin_entries)，避免 main/exports 指向 gitignore 产物时误优先选中 bin/ CLI 壳文件。"""
    lib_found: list[str] = []
    bin_found: list[str] = []
    if not pkg_text.strip():
        return lib_found, bin_found
    try:
        pkg = json.loads(pkg_text.lstrip("\ufeff"))
    except Exception:
        return lib_found, bin_found
    if not isinstance(pkg, dict):
        return lib_found, bin_found

    lib_specs: list[str] = []
    for k in ("source", "main", "module", "browser"):
        v = pkg.get(k)
        if isinstance(v, str) and v.strip():
            lib_specs.append(v.strip())
    exports = pkg.get("exports")
    if isinstance(exports, str) and exports.strip():
        lib_specs.append(exports.strip())
    elif isinstance(exports, dict):
        dot = exports.get(".") if "." in exports else exports
        code_coupling._collect_conditional_targets(dot, lib_specs)

    bin_specs: list[str] = []
    bin_val = pkg.get("bin")
    if isinstance(bin_val, str) and bin_val.strip():
        bin_specs.append(bin_val.strip())
    elif isinstance(bin_val, dict):
        for bv in list(bin_val.values())[:2]:
            if isinstance(bv, str) and bv.strip():
                bin_specs.append(bv.strip())

    for spec in lib_specs:
        hit = code_coupling._match_blob_js(spec, repo_index)
        if hit and _is_safe_entry_path(hit) and hit not in lib_found:
            lib_found.append(hit)
    for spec in bin_specs:
        hit = code_coupling._match_blob_js(spec, repo_index)
        if hit and _is_safe_entry_path(hit) and hit not in lib_found and hit not in bin_found:
            bin_found.append(hit)
    return lib_found, bin_found


_NON_ENTRY_CONFIG_FILE_RE = re.compile(
    r"(?:^|[._-])(?:config|conf|rc)\.(?:[cm]?js|tsx?|jsx?)$"
    r"|^(?:gulpfile|gruntfile|jakefile|webpack|rollup|vite|esbuild|babel|eslint|prettier|"
    r"jest|vitest|postcss|tailwind|tsup|karma|mocha|commitlint|stylelint|playwright|cypress|"
    r"nuxt|next|astro|svelte|gatsby|vue|metro|storybook|setup|conftest)\b",
    re.I,
)


def _discover_entry_candidates(
    root_entries: list[dict[str, Any]],
    sub_trees: dict[str, list[dict[str, Any]]],
    all_blobs: list[dict[str, Any]],
    manifest_texts: dict[str, str],
    repo_index: dict[str, Any],
    *,
    preferred_entry: str = "",
    repo_name: str = "",
) -> list[str]:
    blob_lower_map: dict[str, str] = repo_index.get("blob_lower_map") or {}
    cands: list[str] = []
    repo_stem_low = re.sub(r"[^a-z0-9]+", "", repo_name.lower()) if repo_name else ""

    def _add(p: str, *, allow_config: bool = False) -> None:
        clean = clean_rel_prefix(p)
        if not clean or not _is_safe_entry_path(clean):
            return
        if Path(clean).suffix.lower() not in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm", ".go", ".rs", ".cs"}:
            return
        if is_noise_non_exec_file(clean):
            return
        if not allow_config and _NON_ENTRY_CONFIG_FILE_RE.search(Path(clean).name):
            return
        if clean not in cands:
            cands.append(clean)

    # 1. 用户显式指定 --entry 绝对优先（允许用户显式分析任意脚本）
    if preferred_entry:
        pref_clean = clean_rel_prefix(preferred_entry)
        resolved = blob_lower_map.get(pref_clean.lower(), pref_clean)
        _add(resolved, allow_config=True)

    # 2. package.json 显式库入口（source/main/module/exports；bin 留到末尾兜底）
    pkg_bin_entries: list[str] = []
    if "package.json" in manifest_texts:
        pkg_lib, pkg_bin_entries = _extract_pkg_json_entries(manifest_texts["package.json"], repo_index)
        for p in pkg_lib:
            _add(p)

    # 3. 根目录标准入口（index.ts/index.js/main.py/app.py 等）
    for e in root_entries:
        if e.get("type") != "file":
            continue
        nm = str(e.get("name") or "")
        if ENTRY_FILE_RE.match(nm) and nm.lower() != "skill.md":
            _add(nm)

    # 4. 二级常规源码目录（src/index.ts, lib/index.mjs, src/<repo>.ts, lib/express.js 等）
    for dname in SOURCE_DRILL_DIRS:
        for c in sub_trees.get(dname) or []:
            if c.get("type") == "file":
                cn = str(c.get("name") or "")
                cn_stem_low = re.sub(r"[^a-z0-9]+", "", Path(cn).stem.lower())
                is_named_match = bool(repo_stem_low and cn_stem_low == repo_stem_low)
                if (ENTRY_FILE_RE.match(cn) and cn.lower() != "skill.md") or is_named_match:
                    _add(f"{dname}/{cn}")

    # 5. Python src/<pkg>/__init__.py 或 <pkg>/__init__.py 与深层常见包入口（如 pallets/click、psf/requests）
    if all_blobs:
        pkg_inits: list[str] = []
        src_entries: list[str] = []
        for b in all_blobs:
            bp = clean_rel_prefix(str(b.get("path") or ""))
            parts = bp.split("/")
            if any(seg in IGNORED_CACHE_DIRS or seg.lower() in {"tests", "test", "docs", "examples", "benchmarks"} for seg in parts[:-1]):
                continue
            if len(parts) == 3 and parts[0] in {"src", "lib", "packages"} and parts[2] in {"__init__.py", "index.ts", "index.js", "index.mjs", "main.py"}:
                pkg_inits.append(bp)
            elif len(parts) == 2 and parts[1] == "__init__.py" and not parts[0].startswith("."):
                pkg_inits.append(bp)
            elif len(parts) == 3 and parts[0] == "src" and parts[2] in {"core.py", "cli.py", "app.py", "api.py"}:
                src_entries.append(bp)
        def _pkg_init_sort_key(bp: str) -> tuple[int, str]:
            parts = bp.split("/")
            pkg_dir = parts[1] if parts[0] in {"src", "lib", "packages"} and len(parts) >= 3 else parts[0]
            stem = re.sub(r"[^a-z0-9]+", "", pkg_dir.lower())
            is_match = 0 if (repo_stem_low and stem == repo_stem_low) else 1
            return (is_match, bp)

        for p in sorted(pkg_inits, key=_pkg_init_sort_key)[:3] + sorted(src_entries)[:2]:
            _add(p)

    # 5b. scripts/ 目录仅在未发现主库入口时作为辅助入口探测（避免运维脚本夺舍 Python 主包）
    for dname in SECONDARY_SCRIPT_DIRS:
        for c in sub_trees.get(dname) or []:
            if c.get("type") == "file":
                cn = str(c.get("name") or "")
                if ENTRY_FILE_RE.match(cn) and cn.lower() != "skill.md":
                    _add(f"{dname}/{cn}")

    # 6. 根目录单/双业务源码文件兜底（如 hyalite.js；严格排除 babel/eslint/esbuild/rollup/vite 等构建配置文件）
    if not cands:
        root_code = [
            str(e.get("name") or "")
            for e in root_entries
            if e.get("type") == "file"
            and Path(str(e.get("name") or "")).suffix.lower() in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx"}
            and not is_noise_non_exec_file(str(e.get("name") or ""))
            and not _NON_ENTRY_CONFIG_FILE_RE.search(str(e.get("name") or ""))
        ]
        for rc in root_code[:MAX_REMOTE_ENTRY_SAMPLES]:
            _add(rc)

    # 7. 纯 CLI 工具兜底使用 package.json bin 入口
    for p in pkg_bin_entries:
        _add(p)

    return cands


def _inspect_single_repo(
    *,
    repo_arg: str | None,
    fixture_data: dict[str, Any] | None,
    timeout: int,
    token: str | None,
    cache_ttl: int,
    check_release: bool,
    now_utc: dt.datetime,
    preferred_entry: str = "",
    max_closure_files: int = DEFAULT_MAX_CLOSURE_FILES,
    follow_parent_init: bool = False,
    get_json_fn: Any = None,
    fetch_raw_fn: Any = None,
    fetch_decoded_fn: Any = None,
) -> dict[str, Any]:
    _get_json = get_json_fn or github_get_json
    _fetch_raw = fetch_raw_fn or fetch_raw_text
    _fetch_decoded = fetch_decoded_fn or fetch_decoded_content
    latest_release: dict[str, Any] | None = None
    head_commit: dict[str, Any] | None = None
    fetch_stats = {"rest_api_calls": 0, "raw_static_fetches": 0, "cache_hits": 0}
    unfetched_artifacts: list[str] = []
    truncated_artifacts: list[str] = []
    skipped_artifacts: list[str] = []
    monorepo_parents: list[str] = list(DEFAULT_MONOREPO_PARENT_DIRS)
    pin_locked: bool | None = None
    remote_unscanned_code_count: int | None = None
    entry_coupling: list[dict[str, Any]] | None = None
    entry_closure: dict[str, Any] | None = None
    all_blob_paths: list[str] = []
    release_check_skipped_reason = ""
    is_private_repo = False

    def _rest_get(url: str, *, allow_cache: bool = True) -> Any:
        try:
            data_obj, meta = _get_json(
                url,
                timeout=timeout,
                token=token,
                cache_ttl=cache_ttl,
                allow_cache=allow_cache,
            )
        except FileNotFoundError:
            # 404 依然实际消耗了 1 次 REST 配额，诚实计入统计
            fetch_stats["rest_api_calls"] += 1
            raise
        if meta.get("from_cache"):
            fetch_stats["cache_hits"] += 1
        else:
            fetch_stats["rest_api_calls"] += 1
        return data_obj

    def _fetch_file_pinned(target_repo: str, ref: str, path_str: str, *, expected_exists: bool) -> str | None:
        status = "private_skip"
        if not (is_private_repo and token):
            txt, from_cache, status, truncated = _fetch_raw(
                target_repo,
                ref,
                path_str,
                timeout=timeout,
                cache_ttl=cache_ttl,
                allow_cache=(not token),
            )
            if status == "ok":
                if from_cache:
                    fetch_stats["cache_hits"] += 1
                else:
                    fetch_stats["raw_static_fetches"] += 1
                if truncated and path_str not in truncated_artifacts:
                    truncated_artifacts.append(path_str)
                return txt

        if (is_private_repo and token) or status == "error":
            c_txt, c_cache, c_status, c_trunc = _fetch_decoded(
                target_repo,
                path_str,
                ref,
                timeout,
                token,
                cache_ttl,
            )
            if c_cache:
                fetch_stats["cache_hits"] += 1
            elif c_status in {"ok", "not_found", "truncated"}:
                fetch_stats["rest_api_calls"] += 1
            if c_status == "ok":
                if c_trunc and path_str not in truncated_artifacts:
                    truncated_artifacts.append(path_str)
                return c_txt
            if c_status == "truncated" and path_str not in truncated_artifacts:
                truncated_artifacts.append(path_str)
            status = c_status

        if expected_exists or status in {"error", "truncated"}:
            if path_str not in unfetched_artifacts:
                unfetched_artifacts.append(path_str)
        return None

    if fixture_data is not None:
        repo_meta = fixture_data["repo"]
        root_entries = fixture_data.get("root_entries") or []
        sub_trees = fixture_data.get("sub_trees") or {}
        manifest_texts = dict(fixture_data.get("manifests") or {})
        extra_files = dict(fixture_data.get("files") or {})
        all_offline_code = dict(manifest_texts)
        all_offline_code.update(extra_files)
        readme_text = str(fixture_data.get("readme") or "")
        latest_release = fixture_data.get("latest_release")
        head_commit = fixture_data.get("head_commit")
        unfetched_artifacts = list(fixture_data.get("unfetched_artifacts") or [])
        truncated_artifacts = list(fixture_data.get("truncated_artifacts") or [])
        skipped_artifacts = list(fixture_data.get("skipped_artifacts") or [])
        pin_locked = fixture_data.get("pin_locked")
        if "remote_unscanned_code_count" in fixture_data:
            remote_unscanned_code_count = int(fixture_data["remote_unscanned_code_count"])
        all_blob_paths = list(fixture_data.get("all_blob_paths") or sorted(all_offline_code.keys()))
        repo_index = code_coupling.build_repo_module_index(
            all_blob_paths,
            tsconfig_text=all_offline_code.get("tsconfig.json") or all_offline_code.get("jsconfig.json") or "",
            package_json_text=all_offline_code.get("package.json") or "",
        )
        all_blobs_mock = [{"path": p, "size": 0} for p in all_blob_paths]
        entry_cands = _discover_entry_candidates(
            root_entries, sub_trees, all_blobs_mock, manifest_texts, repo_index,
            preferred_entry=preferred_entry, repo_name=str(repo_meta.get("name") or ""),
        )
        pref_clean = clean_rel_prefix(preferred_entry) if preferred_entry else ""
        pref_resolved = (repo_index.get("blob_lower_map") or {}).get(pref_clean.lower(), pref_clean) if pref_clean else ""
        sampled = {ec: all_offline_code[ec] for ec in entry_cands[:MAX_REMOTE_ENTRY_SAMPLES] if ec in all_offline_code}
        try:
            if pref_clean:
                if pref_resolved in all_offline_code and Path(pref_resolved).suffix.lower() in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm", ".go", ".rs", ".cs"}:
                    entry_coupling = code_coupling.analyze_entry_files_coupling({pref_resolved: all_offline_code[pref_resolved]}, repo_index=repo_index)
                    entry_closure = code_coupling.trace_minimal_closure(
                        pref_resolved,
                        lambda p: all_offline_code.get(p),
                        repo_index,
                        initial_code_map=all_offline_code,
                        max_files=max(1, min(30, max_closure_files)),
                        follow_parent_init=follow_parent_init,
                    )
                else:
                    entry_closure = _missing_explicit_entry_closure(pref_clean, "显式指定的入口文件不存在、暂不支持解析或拉取失败")
                    if f"entry:{pref_clean}" not in unfetched_artifacts:
                        unfetched_artifacts.append(f"entry:{pref_clean}")
            elif sampled:
                entry_coupling = code_coupling.analyze_entry_files_coupling(sampled, repo_index=repo_index)
                primary_entry = entry_cands[0] if entry_cands and entry_cands[0] in all_offline_code else next(iter(sampled))
                entry_closure = code_coupling.trace_minimal_closure(
                    primary_entry,
                    lambda p: all_offline_code.get(p),
                    repo_index,
                    initial_code_map=all_offline_code,
                    max_files=max(1, min(30, max_closure_files)),
                    follow_parent_init=follow_parent_init,
                )
        except Exception:
            entry_closure = _missing_explicit_entry_closure(pref_clean or (entry_cands[0] if entry_cands else "unknown"), "入口微闭包解析异常")
            if f"entry:{pref_clean or 'auto'}" not in unfetched_artifacts:
                unfetched_artifacts.append(f"entry:{pref_clean or 'auto'}")
    else:
        target = validate_owner_repo(repo_arg or "")
        owner, repo_name = target.split("/", 1)
        q_owner = urllib.parse.quote(owner, safe="")
        q_repo = urllib.parse.quote(repo_name, safe="")
        repo_api = f"{GITHUB_API_BASE}/repos/{q_owner}/{q_repo}"

        cached_meta = read_cached_repo_meta(target, token, cache_ttl) if cache_ttl > 0 else None
        if cached_meta is not None:
            repo_meta = cached_meta
            fetch_stats["cache_hits"] += 1
        else:
            repo_meta = _rest_get(repo_api, allow_cache=False)
            if cache_ttl > 0:
                cache_repo_meta(target, repo_meta, token, cache_ttl)

        is_private_repo = bool(repo_meta.get("private"))
        default_branch = str(repo_meta.get("default_branch") or "main")

        pinned_sha = ""
        try:
            q_branch = "/".join(urllib.parse.quote(seg, safe="") for seg in default_branch.split("/"))
            cm_obj = _rest_get(f"{repo_api}/commits/{q_branch}", allow_cache=False)
            if isinstance(cm_obj, dict) and COMMIT_SHA_RE.fullmatch(str(cm_obj.get("sha") or "")):
                pinned_sha = str(cm_obj["sha"])
                head_commit = {
                    "sha": pinned_sha,
                    "date": str(((cm_obj.get("commit") or {}).get("committer") or {}).get("date") or ""),
                }
        except Exception:
            pass

        if pinned_sha:
            pin_locked = True
            active_ref = pinned_sha
        else:
            pin_locked = False
            active_ref = default_branch
            unfetched_artifacts.append("head_commit_sha")

        root_entries = []
        sub_trees = {}
        all_blobs: list[dict[str, Any]] = []
        tree_truncated = False
        if pinned_sha:
            try:
                root_entries, sub_trees, all_blobs, tree_truncated = fetch_recursive_tree(repo_api, pinned_sha, _rest_get)
                if tree_truncated:
                    unfetched_artifacts.append("recursive_git_tree(truncated)")
            except Exception:
                # 递归树拉取失败绝不静默降级，显式记入覆盖缺口
                root_entries = []
                sub_trees = {}
                all_blobs = []
                tree_truncated = True
                unfetched_artifacts.append("recursive_git_tree(failed)")
        if not root_entries:
            try:
                q_active_ref = urllib.parse.quote(active_ref, safe="")
                raw_contents = _rest_get(f"{repo_api}/contents?ref={q_active_ref}", allow_cache=bool(pinned_sha))
                if isinstance(raw_contents, list):
                    root_entries = raw_contents
                    if len(root_entries) >= 1000:
                        tree_truncated = True
                        unfetched_artifacts.append("root_entries(>=1000 truncated)")
            except FileNotFoundError:
                unfetched_artifacts.append("empty_repository_or_no_contents")
        if not all_blobs and "full_tree_unavailable" not in unfetched_artifacts:
            unfetched_artifacts.append("full_tree_unavailable")

        if check_release:
            try:
                rel_obj = _rest_get(f"{repo_api}/releases/latest", allow_cache=False)
                if isinstance(rel_obj, dict) and rel_obj.get("tag_name"):
                    tag_nm = str(rel_obj.get("tag_name") or "")
                    tag_sha = resolve_tag_commit_sha(target, tag_nm, _rest_get)
                    latest_release = {
                        "tag_name": tag_nm,
                        "published_at": str(rel_obj.get("published_at") or ""),
                        "tag_sha": tag_sha,
                    }
            except Exception:
                pass
        else:
            release_check_skipped_reason = "默认跳过 Release Tag 核对以将 REST 控制在 3 次（可加 `--check-release` 显式开启）"

        all_blob_paths = [str(b["path"]) for b in all_blobs]
        blob_path_set = set(all_blob_paths)

        root_map_lower: dict[str, list[str]] = {}
        for e in root_entries:
            nm = str(e.get("name") or "")
            if nm:
                root_map_lower.setdefault(nm.lower(), []).append(nm)
        root_dirs = {str(e.get("name") or "") for e in root_entries if e.get("type") == "dir"}

        manifest_texts: dict[str, str] = {}
        for mf in ROOT_MANIFEST_FILES:
            actuals = root_map_lower.get(mf.lower()) or []
            if actuals:
                for actual in actuals:
                    txt = _fetch_file_pinned(target, active_ref, actual, expected_exists=True)
                    if txt is not None:
                        manifest_texts[actual] = txt
            elif tree_truncated and mf in {"package.json", "pyproject.toml", "setup.py", "tsconfig.json", "SKILL.md"}:
                txt = _fetch_file_pinned(target, active_ref, mf, expected_exists=False)
                if txt is not None:
                    manifest_texts[mf] = txt

        direct_workspace_pkgs: list[str] = []
        for key_ws, fn_ws in (
            ("package.json", _extract_workspace_entries_from_pkg),
            ("pnpm-workspace.yaml", _extract_workspace_entries_from_pnpm),
        ):
            if key_ws in manifest_texts:
                p_ws, d_ws, u_ws = fn_ws(manifest_texts[key_ws])
                for p in p_ws:
                    if p not in monorepo_parents:
                        if len(monorepo_parents) < MAX_WORKSPACE_PARENTS:
                            monorepo_parents.append(p)
                        else:
                            skipped_artifacts.append(f"{p}/ (超过 {MAX_WORKSPACE_PARENTS} 个 workspace 父目录上限)")
                for d in d_ws:
                    if d not in direct_workspace_pkgs:
                        direct_workspace_pkgs.append(d)
                skipped_artifacts.extend(u_ws)

        subpkg_prefixes: list[str] = []
        for d_pkg in direct_workspace_pkgs:
            if "/" in d_pkg:
                exists_direct = any(bp.startswith(d_pkg + "/") for bp in blob_path_set) or tree_truncated
            else:
                exists_direct = d_pkg in root_dirs or tree_truncated
            if exists_direct and d_pkg not in subpkg_prefixes:
                subpkg_prefixes.append(d_pkg)
        for parent_dir in monorepo_parents:
            for child in sub_trees.get(parent_dir) or []:
                if child.get("type") == "dir":
                    cname = str(child.get("name") or "")
                    if cname and SAFE_PATH_RE.fullmatch(cname):
                        subpkg_prefixes.append(f"{parent_dir}/{cname}")

        for idx_sp, prefix in enumerate(subpkg_prefixes):
            if idx_sp >= MAX_MONOREPO_SUBPACKAGES:
                skipped_artifacts.append(f"{prefix}/ (超过 {MAX_MONOREPO_SUBPACKAGES} 个子包上限)")
                continue
            for pf in SUBPKG_PROBE_FILES:
                rel_p = f"{prefix}/{pf}"
                if rel_p in blob_path_set or tree_truncated:
                    txt = _fetch_file_pinned(target, active_ref, rel_p, expected_exists=(rel_p in blob_path_set))
                    if txt is not None:
                        manifest_texts[rel_p] = txt

        readme_text = ""
        readme_actuals: list[str] = []
        for low_key in ("readme.md", "readme.rst", "readme.txt"):
            readme_actuals.extend(root_map_lower.get(low_key) or [])
        failed_readmes: list[str] = []
        for rcand in readme_actuals[:2]:
            txt = _fetch_file_pinned(target, active_ref, rcand, expected_exists=False)
            if txt is not None:
                readme_text = txt
                break
            failed_readmes.append(rcand)
        if not readme_text and failed_readmes:
            for fr in failed_readmes:
                if fr not in unfetched_artifacts:
                    unfetched_artifacts.append(fr)

        # 建立全仓模块表 + tsconfig/package 别名索引，驱动入口耦合度与 BFS 最小可剥离微闭包（0 额外 REST）
        repo_index = code_coupling.build_repo_module_index(
            all_blob_paths,
            tsconfig_text=manifest_texts.get("tsconfig.json") or manifest_texts.get("jsconfig.json") or "",
            package_json_text=manifest_texts.get("package.json") or "",
        )
        entry_code_candidates = _discover_entry_candidates(
            root_entries, sub_trees, all_blobs, manifest_texts, repo_index,
            preferred_entry=preferred_entry, repo_name=repo_name,
        )

        fetched_code_cache: dict[str, str] = {
            k: v for k, v in manifest_texts.items() if Path(k).suffix.lower() in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm", ".go", ".rs", ".cs"}
        }

        def _fetch_closure_file(path_str: str) -> str | None:
            clean = clean_rel_prefix(path_str)
            if clean in fetched_code_cache:
                return fetched_code_cache[clean]
            if not _is_safe_entry_path(clean):
                return None
            txt = _fetch_file_pinned(target, active_ref, clean, expected_exists=(clean in blob_path_set or not all_blobs))
            if txt is not None:
                fetched_code_cache[clean] = txt
            return txt

        pref_clean = clean_rel_prefix(preferred_entry) if preferred_entry else ""
        pref_resolved = (repo_index.get("blob_lower_map") or {}).get(pref_clean.lower(), pref_clean) if pref_clean else ""

        sampled_entry_code: dict[str, str] = {}
        try:
            if pref_clean:
                # 显式指定 --entry 时严禁静默回退到其他入口！
                if Path(pref_resolved).suffix.lower() not in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm", ".go", ".rs", ".cs"}:
                    entry_closure = _missing_explicit_entry_closure(pref_clean, "显式指定的入口文件后缀暂不支持微闭包解析")
                    if f"entry:{pref_clean}" not in unfetched_artifacts:
                        unfetched_artifacts.append(f"entry:{pref_clean}")
                elif all_blobs and pref_resolved not in blob_path_set:
                    entry_closure = _missing_explicit_entry_closure(pref_clean, "显式指定的入口文件在锁版仓库目录树中不存在")
                    if f"entry:{pref_clean}" not in unfetched_artifacts:
                        unfetched_artifacts.append(f"entry:{pref_clean}")
                else:
                    txt = _fetch_closure_file(pref_resolved)
                    if txt is not None:
                        sampled_entry_code[pref_resolved] = txt
                        manifest_texts.setdefault(pref_resolved, txt)
                        entry_coupling = code_coupling.analyze_entry_files_coupling(sampled_entry_code, repo_index=repo_index)
                        entry_closure = code_coupling.trace_minimal_closure(
                            pref_resolved,
                            _fetch_closure_file,
                            repo_index,
                            initial_code_map=fetched_code_cache,
                            max_files=max(1, min(30, max_closure_files)),
                            follow_parent_init=follow_parent_init,
                        )
                    else:
                        entry_closure = _missing_explicit_entry_closure(pref_clean, "显式指定的入口文件拉取失败")
                        if f"entry:{pref_clean}" not in unfetched_artifacts:
                            unfetched_artifacts.append(f"entry:{pref_clean}")
            else:
                for ec in entry_code_candidates:
                    if len(sampled_entry_code) >= MAX_REMOTE_ENTRY_SAMPLES:
                        break
                    txt = _fetch_closure_file(ec)
                    if txt is not None:
                        sampled_entry_code[ec] = txt
                        manifest_texts.setdefault(ec, txt)
                if sampled_entry_code:
                    entry_coupling = code_coupling.analyze_entry_files_coupling(sampled_entry_code, repo_index=repo_index)
                    primary_entry = entry_code_candidates[0] if entry_code_candidates[0] in sampled_entry_code else next(iter(sampled_entry_code))
                    entry_closure = code_coupling.trace_minimal_closure(
                        primary_entry,
                        _fetch_closure_file,
                        repo_index,
                        initial_code_map=fetched_code_cache,
                        max_files=max(1, min(30, max_closure_files)),
                        follow_parent_init=follow_parent_init,
                    )
            if entry_closure:
                trunc_set = set(truncated_artifacts)
                for cf in entry_closure.get("closure_files") or []:
                    p_cf = cf["path"]
                    if p_cf in fetched_code_cache:
                        manifest_texts.setdefault(p_cf, fetched_code_cache[p_cf])
                    if p_cf in trunc_set:
                        entry_closure["truncated"] = True
                        if entry_closure.get("status") == "COMPLETE":
                            entry_closure["status"] = "PARTIAL"
                            entry_closure["heuristic_label"] = "🟡 闭环内存在超 250KB 截断文件，静态依赖不完整（须克隆本地核查）"
        except Exception:
            entry_closure = _missing_explicit_entry_closure(pref_clean or (entry_code_candidates[0] if entry_code_candidates else "unknown"), "入口微闭包解析异常")
            if f"entry:{pref_clean or 'auto'}" not in unfetched_artifacts:
                unfetched_artifacts.append(f"entry:{pref_clean or 'auto'}")

        if all_blobs:
            fetched_low = {k.replace("\\", "/").lower() for k in manifest_texts}
            unscanned_cnt = 0
            for b in all_blobs:
                bp = b["path"]
                parts = bp.split("/")
                if any(seg in IGNORED_CACHE_DIRS for seg in parts[:-1]):
                    continue
                if is_noise_non_exec_file(bp):
                    continue
                if Path(bp).suffix.lower() in SOURCE_SCRIPT_EXTS and bp.lower() not in fetched_low:
                    unscanned_cnt += 1
            remote_unscanned_code_count = unscanned_cnt

        keep_dirs = set(NOTABLE_DRILL_DIRS) | set(monorepo_parents)
        src_kept = 0
        for d in SOURCE_DRILL_DIRS:
            if d in sub_trees and d not in keep_dirs and src_kept < 2:
                keep_dirs.add(d)
                src_kept += 1
        sub_trees = {k: v for k, v in sub_trees.items() if k in keep_dirs}

    return analyze_inspection_payload(
        repo_meta,
        root_entries,
        sub_trees,
        manifest_texts,
        readme_text,
        now_utc,
        latest_release=latest_release,
        head_commit=head_commit,
        fetch_stats=fetch_stats if fixture_data is None else None,
        unfetched_artifacts=unfetched_artifacts,
        truncated_artifacts=truncated_artifacts,
        skipped_artifacts=skipped_artifacts,
        monorepo_parents=monorepo_parents,
        pin_locked=pin_locked,
        remote_unscanned_code_count=remote_unscanned_code_count,
        entry_coupling=entry_coupling,
        entry_closure=entry_closure,
        all_blob_paths=all_blob_paths,
        release_check_skipped_reason=release_check_skipped_reason,
    )

