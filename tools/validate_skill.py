#!/usr/bin/env python3
"""
validate_skill.py — WorkBuddy 开放平台 & 通用 Agent Skill 上架合规自检门禁（支持单技能或全仓扫描）。
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import unicodedata
import urllib.parse
import zipfile
from pathlib import Path, PurePosixPath

REQUIRED_FRONTMATTER_FIELDS = (
    "name",
    "display_name",
    "display_name_en",
    "description",
    "description_zh",
    "description_en",
    "version",
    "author",
    "license",
)

SECRET_PATTERNS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b"),
    re.compile(r"\bglpat-[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----"),
)
RAW_BYTES_SECRET_PATTERNS = tuple(re.compile(p.pattern.encode("ascii")) for p in SECRET_PATTERNS)

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
YAML_RESERVED_LEADING = frozenset("@`&*!%{[")
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
MAX_ZIP_ENTRY_BYTES = 10_000_000
MAX_ZIP_TOTAL_BYTES = 50_000_000
FENCED_CODE_SPLIT_RE = re.compile(r"(```[\s\S]*?```)")
INLINE_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\r\n]+)\)")
REF_LINK_RE = re.compile(r"^\s*\[[^\]]+\]:\s*(\S+)", re.M)
BACKTICK_CODE_RE = re.compile(r"`([^`\r\n]+)`")
SCRIPT_TOKEN_RE = re.compile(
    r"(?:\{skillBaseDir\}[/\\])?([A-Za-z0-9_./\\-]+\.(?:py|sh|ps1))\b"
)
EXTERNAL_ECOSYSTEM_SCRIPTS = {"setup.py", "manage.py", "conftest.py"}
IGNORED_PACK_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}
TEXT_NORMALIZE_EXTS = frozenset({".py", ".md", ".json", ".yml", ".yaml", ".txt", ".sh", ".toml", ".svg", ".cfg"})


def normalize_pack_bytes(rel_posix: str, raw: bytes) -> bytes:
    """对纯文本打包文件统一换行符 CRLF -> LF，保证 Windows 与 Linux 产出完全一致的 ZIP 与文件 SHA-256。"""
    if PurePosixPath(rel_posix).suffix.lower() in TEXT_NORMALIZE_EXTS and b"\x00" not in raw:
        return raw.replace(b"\r\n", b"\n")
    return raw


def _is_symlink_or_junction(p: Path) -> bool:
    if p.is_symlink():
        return True
    if hasattr(p, "is_junction"):
        try:
            if p.is_junction():
                return True
        except OSError:
            pass
    if os.name == "nt":
        try:
            attrs = getattr(os.lstat(p), "st_file_attributes", 0)
            if attrs & 0x400:
                return True
        except OSError:
            pass
    return False


def _has_hardcoded_secret(raw_bytes: bytes) -> bool:
    """支持 UTF-8 / UTF-16 (带/不带 BOM) 解码与原始字节层正则扫描，堵死 UTF-16 绕过密钥门禁。"""
    # 1. 原始字节 ASCII 层必扫（即使真正二进制文件藏明文密钥也逃不掉）
    for bpat in RAW_BYTES_SECRET_PATTERNS:
        if bpat.search(raw_bytes):
            return True
    # 2. 文本解码层（处理 UTF-16 BOM 及无 BOM 的 UTF-16LE/BE）
    candidates: list[str] = []
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        candidates.append(raw_bytes.decode("utf-16", errors="replace"))
    elif b"\x00" in raw_bytes[:8192]:
        sample = raw_bytes[:8192]
        even_nuls = sample[0::2].count(0)
        odd_nuls = sample[1::2].count(0)
        half = max(1, len(sample) // 2)
        if odd_nuls / half >= 0.3:
            candidates.append(raw_bytes.decode("utf-16-le", errors="replace"))
        if even_nuls / half >= 0.3:
            candidates.append(raw_bytes.decode("utf-16-be", errors="replace"))
    else:
        candidates.append(raw_bytes.decode("utf-8", errors="replace"))
    for txt in candidates:
        for pat in SECRET_PATTERNS:
            if pat.search(txt):
                return True
    return False


def _parse_yaml_scalar(raw_val: str, field_label: str) -> str:
    cleaned = raw_val.strip()
    if not cleaned:
        return ""
    if cleaned[0] in {'"', "'"}:
        q = cleaned[0]
        # 严格校验成对引号：拒绝 `"a"b"` 这类畸形引号串
        escaped = False
        end_idx = -1
        for i in range(1, len(cleaned)):
            ch = cleaned[i]
            if escaped:
                escaped = False
                continue
            if q == '"' and ch == "\\":
                escaped = True
                continue
            if ch == q:
                end_idx = i
                break
        if end_idx == -1:
            raise ValueError(f"YAML 语法错误：字段 `{field_label}` 引号未闭合")
        trailing = cleaned[end_idx + 1 :].strip()
        if trailing and not trailing.startswith("#"):
            raise ValueError(f"YAML 语法错误：字段 `{field_label}` 闭合引号后存在非法尾随字符：{trailing!r}")
        inner = cleaned[1:end_idx]
        if q == '"':
            inner = inner.replace('\\"', '"').replace("\\\\", "\\")
        return inner

    # 未加引号的标量：剥离行内 ` # comment`
    cleaned = re.sub(r"\s+#.*$", "", cleaned).strip()
    if cleaned and cleaned[0] in YAML_RESERVED_LEADING:
        raise ValueError(
            f"YAML 语法风险：字段 `{field_label}` 的未加引号值以保留字符 `{cleaned[0]}` 开头，请包裹双引号。"
        )
    if ": " in cleaned or cleaned.endswith(":"):
        raise ValueError(
            f"YAML 语法风险：字段 `{field_label}` 的未加引号值中包含 `: `（会被严格 YAML 解析器拒收），请为该值包裹双引号。"
        )
    return cleaned


def parse_frontmatter(md_text: str) -> tuple[dict[str, str], str]:
    lines = md_text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("SKILL.md 缺少起始 YAML Frontmatter 分隔符 `---`")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError("SKILL.md 缺少结束 YAML Frontmatter 分隔符 `---`")

    fm: dict[str, str] = {}
    current_key: str | None = None
    in_block = False
    for lineno, line in enumerate(lines[1:end_idx], start=2):
        if not line.strip():
            continue
        if line.startswith("\t"):
            raise ValueError(f"YAML 语法错误（第 {lineno} 行）：Frontmatter 禁止使用 Tab 缩进")
        if line.lstrip().startswith("#") and not in_block:
            continue
        if not line[0].isspace():
            if ":" not in line:
                raise ValueError(f"YAML 语法错误（第 {lineno} 行）：顶层键行缺少 `:` 分隔符（禁止未缩进续行）：{line!r}")
            key, val = line.split(":", 1)
            key = key.strip()
            if not re.fullmatch(r"[A-Za-z0-9_-]+", key):
                raise ValueError(f"YAML 语法错误（第 {lineno} 行）：顶层键名不合法：{key!r}")
            if key in fm:
                raise ValueError(f"YAML 语法错误（第 {lineno} 行）：检测到重复键 `{key}`")
            cleaned = val.strip()
            if cleaned in {"|", ">", "|-", ">-"}:
                fm[key] = ""
                in_block = True
            else:
                fm[key] = _parse_yaml_scalar(cleaned, key)
                in_block = False
            current_key = key
        elif current_key is not None:
            stripped = line.strip()
            if stripped.startswith("- ") and not in_block:
                item = _parse_yaml_scalar(stripped[2:], f"{current_key}[]")
            else:
                item = stripped
            prev = fm.get(current_key, "")
            fm[current_key] = (prev + "\n" + item).strip() if prev else item
        else:
            raise ValueError(f"YAML 语法错误（第 {lineno} 行）：缩进行缺少归属键")

    return fm, "\n".join(lines[end_idx + 1 :])


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _extract_link_target(raw_target: str) -> str:
    t = raw_target.strip()
    if t.startswith("<") and ">" in t:
        t = t[1 : t.index(">")].strip()
    else:
        # 剥离 Markdown 可选 title：path "title" 或 path 'title'
        m = re.match(r'^(\S+)(?:\s+(?:"[^"]*"|\'[^\']*\'))?$', t)
        if m:
            t = m.group(1)
    t = t.split("#", 1)[0].split("?", 1)[0].strip()
    return urllib.parse.unquote(t)


def _validate_markdown_links(md_file: Path, md_body: str, skill_root: Path, skill_name: str, errors: list[str]) -> None:
    # 剥离围栏代码块后再检相对链接，避免误报代码示例
    outside_code = "".join(
        seg for idx, seg in enumerate(FENCED_CODE_SPLIT_RE.split(md_body)) if idx % 2 == 0
    )
    targets: list[str] = [m.group(1) for m in INLINE_LINK_RE.finditer(outside_code)]
    targets.extend(m.group(1) for m in REF_LINK_RE.finditer(outside_code))
    rel_md = md_file.resolve().relative_to(skill_root).as_posix()

    for raw_t in targets:
        s = raw_t.strip()
        if s.startswith(("http://", "https://", "mailto:", "#")):
            continue
        rel = _extract_link_target(s)
        if not rel:
            continue
        if rel.startswith(("/", "\\")) or WINDOWS_DRIVE_RE.match(rel):
            errors.append(f"[{skill_name}] {rel_md} 包含绝对路径链接（禁止打包外部路径）：{rel}")
            continue
        cand = md_file.parent / rel
        if _is_symlink_or_junction(cand):
            errors.append(f"[{skill_name}] {rel_md} 链接指向符号链接或目录联接（禁止）：{rel}")
            continue
        resolved = cand.resolve()
        if not _is_within(resolved, skill_root):
            errors.append(f"[{skill_name}] {rel_md} 存在路径穿越，链接逃出技能目录：{rel}")
            continue
        if not resolved.exists():
            errors.append(f"[{skill_name}] {rel_md} 引用了不存在的相对路径：{rel}")


def _is_probably_binary(raw: bytes) -> bool:
    return b"\x00" in raw[:8192]


def validate_skill_dir(skill_dir: Path) -> list[str]:
    errors: list[str] = []
    skill_root = skill_dir.resolve()
    skill_md = skill_dir / "SKILL.md"
    if _is_symlink_or_junction(skill_md):
        return [f"核心文件不能为符号链接或目录联接：{skill_md}"]
    if not skill_md.is_file():
        return [f"缺少核心文件：{skill_md}"]

    try:
        text = skill_md.read_text(encoding="utf-8")
    except Exception as exc:
        return [f"无法按 UTF-8 读取 SKILL.md：{exc}"]

    try:
        fm, body = parse_frontmatter(text)
    except ValueError as exc:
        return [str(exc)]

    for field in REQUIRED_FRONTMATTER_FIELDS:
        if not fm.get(field):
            errors.append(f"[{skill_dir.name}] Frontmatter 缺少必填字段：`{field}`")

    name = fm.get("name", "")
    if name and not NAME_RE.fullmatch(name):
        errors.append(f"[{skill_dir.name}] `name` 格式不合法：{name}")
    if name and skill_dir.name != name:
        errors.append(f"[{skill_dir.name}] `name` ({name}) 与目录名 ({skill_dir.name}) 不一致")

    version = fm.get("version", "")
    if version and not SEMVER_RE.fullmatch(version):
        errors.append(f"[{skill_dir.name}] `version` 不符合语义化版本规范：{version}")

    # 收集包内全部脚本（相对路径与基名）
    bundled_script_relpaths: set[str] = set()
    bundled_script_names: set[str] = set()
    for p in skill_dir.rglob("*"):
        if _is_symlink_or_junction(p):
            errors.append(f"[{skill_dir.name}] 禁止在技能目录中放置符号链接或目录联接：{p.relative_to(skill_dir).as_posix()}")
            continue
        if not p.is_file():
            continue
        if "__pycache__" in p.parts or p.suffix == ".pyc":
            continue
        if p.suffix.lower() in {".py", ".sh", ".ps1"}:
            bundled_script_relpaths.add(p.relative_to(skill_dir).as_posix())
            bundled_script_names.add(p.name)

    for file_path in sorted(skill_dir.rglob("*"), key=lambda x: x.as_posix()):
        if _is_symlink_or_junction(file_path) or not file_path.is_file():
            continue
        if "__pycache__" in file_path.parts or file_path.suffix == ".pyc":
            continue

        rel_posix = file_path.relative_to(skill_dir).as_posix()
        if file_path.name == ".env" or (file_path.name.startswith(".env.") and file_path.name != ".env.example"):
            errors.append(f"[{skill_dir.name}] 禁止打包敏感环境文件：{rel_posix}")

        try:
            raw_bytes = file_path.read_bytes()
        except OSError as exc:
            errors.append(f"[{skill_dir.name}] 无法读取文件 {rel_posix}: {exc}")
            continue

        # 对全部文件执行 UTF-8 / UTF-16 / 原始字节层扩展密钥扫描
        if _has_hardcoded_secret(raw_bytes):
            errors.append(f"[{skill_dir.name}] 检测到疑似硬编码密钥或私钥：{rel_posix}")

        if file_path.suffix.lower() == ".md":
            md_text = raw_bytes.decode("utf-8", errors="replace")
            md_body = body if file_path.resolve() == skill_md.resolve() else md_text
            _validate_markdown_links(file_path, md_body, skill_root, skill_dir.name, errors)

            # 同步检查围栏代码块与行内单反引号里的脚本引用（含 {skillBaseDir}/scripts/*.py）
            code_snippets: list[str] = []
            parts_md = FENCED_CODE_SPLIT_RE.split(md_text)
            for idx_p, seg in enumerate(parts_md):
                if idx_p % 2 == 1:
                    code_snippets.append(seg)
                else:
                    code_snippets.extend(cm.group(1) for cm in BACKTICK_CODE_RE.finditer(seg))
            for snippet in code_snippets:
                for sm in SCRIPT_TOKEN_RE.finditer(snippet):
                    ref_raw = sm.group(1).replace("\\", "/")
                    while ref_raw.startswith("./"):
                        ref_raw = ref_raw[2:]
                    if "/" in ref_raw:
                        if ref_raw not in bundled_script_relpaths:
                            errors.append(
                                f"[{skill_dir.name}] 文档 {rel_posix} 引用了包内不存在的脚本路径 `{ref_raw}`（会被开放平台判为内置文件缺失）"
                            )
                    else:
                        if ref_raw not in bundled_script_names and ref_raw not in EXTERNAL_ECOSYSTEM_SCRIPTS:
                            errors.append(
                                f"[{skill_dir.name}] 文档 {rel_posix} 引用了包内不存在的脚本 `{ref_raw}`（会被开放平台判为内置文件缺失）"
                            )

        if file_path.suffix.lower() == ".py":
            if b"\x00" in raw_bytes:
                errors.append(f"[{skill_dir.name}] Python 脚本包含非法 NUL 字节：{rel_posix}")
            else:
                try:
                    py_src = raw_bytes.decode("utf-8")
                    compile(py_src, str(file_path), "exec")
                except (SyntaxError, UnicodeDecodeError, ValueError) as exc:
                    errors.append(f"[{skill_dir.name}] Python 源码解析/语法错误 {rel_posix}: {exc}")

    return errors


def _expected_skill_file_hashes(skill_dir: Path) -> dict[str, str]:
    root = skill_dir.resolve()
    hashes: dict[str, str] = {}
    for p in sorted(root.rglob("*"), key=lambda x: x.as_posix()):
        if _is_symlink_or_junction(p) or not p.is_file():
            continue
        rel = p.relative_to(root)
        if "__pycache__" in rel.parts or p.suffix == ".pyc" or p.name in IGNORED_PACK_NAMES:
            continue
        rel_posix = rel.as_posix()
        hashes[rel_posix] = hashlib.sha256(normalize_pack_bytes(rel_posix, p.read_bytes())).hexdigest()
    return hashes


def _check_zip_member_path(member: str, zip_name: str) -> tuple[str, list[str]]:
    """跨平台校验 ZIP 条目路径（拦截反斜杠穿越、盘符绝对路径、NTFS 冒号与 Windows 保留设备名）。"""
    errs: list[str] = []
    norm = member.replace("\\", "/")
    if "\\" in member:
        errs.append(f"[{zip_name}] ZIP 包含反斜杠路径分隔符（存在跨平台穿越风险）：{member}")
    if norm.startswith("/") or WINDOWS_DRIVE_RE.match(norm) or "//" in norm:
        errs.append(f"[{zip_name}] ZIP 包含绝对/非法路径：{member}")
    elif ":" in norm:
        errs.append(f"[{zip_name}] ZIP 条目名包含非法字符 `:`（NTFS ADS 风险）：{member}")
    parts = PurePosixPath(norm).parts
    if ".." in parts:
        errs.append(f"[{zip_name}] ZIP 包含路径穿越条目：{member}")
    for seg in parts:
        if seg.endswith((".", " ")):
            errs.append(f"[{zip_name}] ZIP 条目名以句点或空格结尾（Windows 文件名非法）：{member}")
            break
        stem = seg.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED_NAMES:
            errs.append(f"[{zip_name}] ZIP 包含 Windows 保留设备名：{member}")
            break
    return norm, errs


def validate_zip(zip_path: Path, skill_dir: Path | None = None) -> list[str]:
    errors: list[str] = []
    if not zip_path.is_file():
        return [f"找不到 ZIP 文件：{zip_path}"]
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        names = [i.filename for i in infos]
        if "SKILL.md" not in names:
            errors.append(f"[{zip_path.name}] ZIP 根目录未直接包含 SKILL.md（不能多包一层外层目录）")

        seen_fold: set[str] = set()
        zip_hashes: dict[str, str] = {}
        total_uncompressed = 0
        for info in infos:
            member = info.filename
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                errors.append(f"[{zip_path.name}] ZIP 包含禁止的符号链接条目：{member}")

            norm, path_errs = _check_zip_member_path(member, zip_path.name)
            errors.extend(path_errs)
            parts = PurePosixPath(norm).parts

            fold_key = unicodedata.normalize("NFC", norm).casefold()
            if fold_key in seen_fold:
                errors.append(f"[{zip_path.name}] ZIP 包含重复或仅大小写/Unicode 规范化冲突的条目名：{member}")
            seen_fold.add(fold_key)

            base = PurePosixPath(norm).name
            is_sensitive_env = base == ".env" or (base.startswith(".env.") and base != ".env.example")
            if "__pycache__" in parts or norm.endswith(".pyc") or base in IGNORED_PACK_NAMES or is_sensitive_env:
                errors.append(f"[{zip_path.name}] ZIP 混入缓存/系统垃圾或敏感文件：{member}")

            if not info.is_dir():
                if info.file_size > MAX_ZIP_ENTRY_BYTES:
                    errors.append(f"[{zip_path.name}] ZIP 条目超过单文件解压上限 ({MAX_ZIP_ENTRY_BYTES} B)：{member}")
                    continue
                with zf.open(info, "r") as fh:
                    raw = fh.read(MAX_ZIP_ENTRY_BYTES + 1)
                if len(raw) > MAX_ZIP_ENTRY_BYTES:
                    errors.append(f"[{zip_path.name}] ZIP 条目解压后超过上限（疑似 zip 炸弹）：{member}")
                    continue
                total_uncompressed += len(raw)
                if total_uncompressed > MAX_ZIP_TOTAL_BYTES:
                    errors.append(f"[{zip_path.name}] ZIP 总解压体积超过上限 ({MAX_ZIP_TOTAL_BYTES} B)")
                    break
                if _has_hardcoded_secret(raw):
                    errors.append(f"[{zip_path.name}] ZIP 条目检测到疑似硬编码密钥或私钥：{member}")
                zip_hashes[norm] = hashlib.sha256(raw).hexdigest()

        if skill_dir is not None:
            expected = _expected_skill_file_hashes(skill_dir)
            extra_in_zip = sorted(set(zip_hashes) - set(expected))
            missing_in_zip = sorted(set(expected) - set(zip_hashes))
            if extra_in_zip:
                errors.append(f"[{zip_path.name}] ZIP 包含源目录外的多余文件：{', '.join(extra_in_zip)}")
            if missing_in_zip:
                errors.append(f"[{zip_path.name}] ZIP 缺失源目录文件：{', '.join(missing_in_zip)}")
            for rel_k in sorted(set(zip_hashes) & set(expected)):
                if zip_hashes[rel_k] != expected[rel_k]:
                    errors.append(f"[{zip_path.name}] ZIP 文件哈希与源码不一致：{rel_k}")
    return errors


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = argparse.ArgumentParser(description="WorkBuddy 技能合规与打包校验脚本")
    parser.add_argument("target", help="单个 Skill 目录，或包含多个子技能的 skills/ 目录")
    parser.add_argument("--zip", dest="zip_path", help="可选：同步校验对应的 WorkBuddy .zip 包（并核验源码哈希一致）")
    args = parser.parse_args(argv)

    target = Path(args.target)
    skill_dirs = [target] if (target / "SKILL.md").is_file() else sorted(p for p in target.iterdir() if p.is_dir() and (p / "SKILL.md").is_file())
    if not skill_dirs:
        print(f"[FAIL] 未在 {target} 中找到包含 SKILL.md 的技能目录。", file=sys.stderr)
        return 1

    errors: list[str] = []
    for sd in skill_dirs:
        errors.extend(validate_skill_dir(sd))
    if args.zip_path:
        zp = Path(args.zip_path)
        if len(skill_dirs) == 1:
            match_dir: Path | None = skill_dirs[0]
        else:
            # 多技能目录传 --zip 时按 ZIP 内 SKILL.md 的 name 精确匹配，无法匹配直接报错（绝不静默跳过哈希核验！）
            match_dir = None
            try:
                with zipfile.ZipFile(zp, "r") as zf:
                    if "SKILL.md" in zf.namelist():
                        zinfo = zf.getinfo("SKILL.md")
                        if zinfo.file_size <= MAX_ZIP_ENTRY_BYTES:
                            with zf.open(zinfo, "r") as fh:
                                raw_sm = fh.read(MAX_ZIP_ENTRY_BYTES + 1)
                            if len(raw_sm) <= MAX_ZIP_ENTRY_BYTES:
                                zfm, _ = parse_frontmatter(raw_sm.decode("utf-8"))
                                zname = zfm.get("name", "")
                                for sd in skill_dirs:
                                    if sd.name == zname:
                                        match_dir = sd
                                        break
            except Exception:
                pass
            if match_dir is None:
                errors.append(f"[{zp.name}] 无法在多技能目录中匹配该 ZIP 对应的源 Skill 目录，请直接传入单个技能目录。")
        errors.extend(validate_zip(zp, skill_dir=match_dir))

    if errors:
        print(f"[FAIL] 共发现 {len(errors)} 项合规问题：")
        for err in errors:
            print(f"  - {err}")
        return 1

    print(f"[PASS] {len(skill_dirs)} 个 Skill 目录合规校验全部通过：{', '.join(d.name for d in skill_dirs)}")
    if args.zip_path:
        print(f"[PASS] WorkBuddy ZIP 包结构与源码哈希校验通过：{args.zip_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
