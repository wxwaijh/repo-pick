#!/usr/bin/env python3
"""
build_workbuddy_zips.py — 一键为 skills/ 下每个独立技能构建符合 WorkBuddy 开放平台 (open.workbuddy.cn) 规范的独立 ZIP 包。

每个产出的 `<skill-name>-workbuddy.zip` 均满足：
- 解压根目录直接可见 SKILL.md（无外层多余目录）；
- 严禁打包符号链接，自动排除 __pycache__、*.pyc、.DS_Store、Thumbs.db；
- 支持 SOURCE_DATE_EPOCH 实现可复现构建；
- 构建后自动执行 validate_skill_dir + validate_zip（含逐文件 SHA-256 源码一致性比对）。
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import os
import sys
import zipfile
from pathlib import Path

from validate_skill import _is_symlink_or_junction, normalize_pack_bytes, validate_skill_dir, validate_zip

IGNORED_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}


def _deterministic_zip_time() -> tuple[int, int, int, int, int, int] | None:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if not raw:
        return None
    ts = int(raw)
    t = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)
    if t.year < 1980:
        return (1980, 1, 1, 0, 0, 0)
    return (t.year, t.month, t.day, t.hour, t.minute, t.second)


def build_zip(skill_dir: Path, out_zip: Path) -> list[str]:
    skill_dir = skill_dir.resolve()
    out_zip = out_zip.resolve()
    out_zip.parent.mkdir(parents=True, exist_ok=True)

    packed: list[str] = []
    all_entries = sorted(skill_dir.rglob("*"), key=lambda p: p.relative_to(skill_dir).as_posix())
    for p in all_entries:
        if _is_symlink_or_junction(p):
            raise ValueError(f"拒绝打包符号链接或目录联接：{p.relative_to(skill_dir).as_posix()}")

    files = [p for p in all_entries if p.is_file()]
    fixed_dt = _deterministic_zip_time()

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for file_path in files:
            rel = file_path.relative_to(skill_dir)
            if "__pycache__" in rel.parts or file_path.suffix == ".pyc" or file_path.name in IGNORED_NAMES:
                continue
            arcname = rel.as_posix()
            if fixed_dt is not None:
                entry_dt = fixed_dt
            else:
                mt = dt.datetime.fromtimestamp(file_path.stat().st_mtime, tz=dt.timezone.utc)
                entry_dt = (1980, 1, 1, 0, 0, 0) if mt.year < 1980 else (mt.year, mt.month, mt.day, mt.hour, mt.minute, mt.second)
            zinfo = zipfile.ZipInfo(filename=arcname, date_time=entry_dt)
            zinfo.create_system = 3  # 始终固定 POSIX 标识与 0644 权限，保证 Windows 与 Linux 产物完全一致
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = 0o100644 << 16
            payload = normalize_pack_bytes(arcname, file_path.read_bytes())
            zf.writestr(zinfo, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
            packed.append(arcname)
    return packed


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="批量构建 WorkBuddy 开放平台独立技能 ZIP 包")
    parser.add_argument("--skills-root", default=str(repo_root / "skills"), help="skills 根目录")
    parser.add_argument("--out-dir", default=str(repo_root / "dist"), help="输出目录（默认 dist/）")
    args = parser.parse_args(argv)

    skills_root = Path(args.skills_root)
    out_dir = Path(args.out_dir)
    skill_dirs = sorted(p for p in skills_root.iterdir() if p.is_dir() and (p / "SKILL.md").is_file())
    if not skill_dirs:
        print(f"[FAIL] 未在 {skills_root} 发现任何技能目录", file=sys.stderr)
        return 1

    for sd in skill_dirs:
        errs = validate_skill_dir(sd)
        if errs:
            print(f"[FAIL] {sd.name} 源目录校验失败：", file=sys.stderr)
            for e in errs:
                print(f"  - {e}", file=sys.stderr)
            return 1
        out_zip = out_dir / f"{sd.name}-workbuddy.zip"
        packed = build_zip(sd, out_zip)
        zerrs = validate_zip(out_zip, skill_dir=sd)
        if zerrs:
            print(f"[FAIL] {out_zip.name} 打包校验失败：", file=sys.stderr)
            for e in zerrs:
                print(f"  - {e}", file=sys.stderr)
            return 1
        sha256 = hashlib.sha256(out_zip.read_bytes()).hexdigest().upper()
        size_kb = out_zip.stat().st_size / 1024
        print(f"[PASS] {out_zip} ({size_kb:.1f} KB, {len(packed)} 文件) SHA256={sha256[:12]}...{sha256[-6:]}")
        for item in packed:
            print(f"  + {item}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
