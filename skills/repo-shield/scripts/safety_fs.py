#!/usr/bin/env python3
"""
safety_fs.py — repo-shield v2.1.0 文件系统安全边界、逐段 lstat 软链逃逸检测与 .git/HEAD 核验（纯标准库）。
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path, PureWindowsPath
from typing import Any

from safety_rules import (
    AGENT_HIJACK_FILES,
    DOC_AND_CONFIG_NAMES,
    IGNORED_DIRS,
    NESTED_PRIORITY_DIR_MARKERS,
    PRIORITY_DIR_PREFIXES,
    SOURCE_SCRIPT_EXTS,
    VENV_CANDIDATE_DIRS,
    clean_rel_prefix,
    is_noise_non_exec_file,
    is_symlink_or_junction,
    is_within,
)

_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.I)
_GIT_REF_REL_RE = re.compile(r"^refs/[A-Za-z0-9._/\-]+$")
_FORBIDDEN_EXCLUDE_ROOTS = (
    frozenset(p.rstrip("/").lower() for p in PRIORITY_DIR_PREFIXES)
    | frozenset(m.strip("/").lower() for m in NESTED_PRIORITY_DIR_MARKERS)
    | frozenset({".github", ".git", ".windsurf", ".clinerules"})
)
_SVG_REF_RE = re.compile(
    r"""(?:src[ \t]*=[ \t]*["']|!\[[^\[\]\r\n]{0,200}\]\([ \t]*)([A-Za-z0-9_./\\-]{1,240}\.svg)\b""",
    re.I,
)
_WIN_RESERVED_DEVICE_RE = re.compile(r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)", re.I)


def _validate_and_normalize_only_files(only_files: list[str] | set[str] | None) -> list[str]:
    """严格校验 --only-files 相对路径，拒绝绝对路径、盘符、NTFS ADS(:)、Windows 保留设备名、空参数与 .. 穿越。"""
    if only_files is None:
        return []
    raw_list = list(only_files)
    if not raw_list:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_list:
        for piece in str(raw or "").split(","):
            s = piece.strip().replace("\\", "/")
            if not s:
                continue
            if "\x00" in s or ":" in s or s.startswith("/") or PureWindowsPath(s).drive:
                raise ValueError(f"--only-files 仅允许仓内普通相对路径（禁止绝对路径/盘符/NTFS流）：{raw!r}")
            parts = [p for p in s.split("/") if p not in ("", ".")]
            if not parts or any(p == ".." or _WIN_RESERVED_DEVICE_RE.match(p) for p in parts):
                raise ValueError(f"--only-files 包含非法或保留设备路径片段：{raw!r}")
            norm = "/".join(parts)
            if norm not in seen:
                seen.add(norm)
                out.append(norm)
    if not out:
        raise ValueError("--only-files 参数不能为空字符串，请传入至少一个仓内相对文件路径")
    return out


def _symlink_escapes_safely(
    entry: Path,
    root_resolved: Path,
    *,
    max_hops: int = 16,
    alt_root_abs: Path | None = None,
    is_sym_fn: Any = None,
) -> tuple[bool, Path | None]:
    _is_sym = is_sym_fn or is_symlink_or_junction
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
        if _is_sym(cur_cand):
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


