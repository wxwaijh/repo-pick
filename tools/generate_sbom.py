#!/usr/bin/env python3
"""
generate_sbom.py — 零第三方依赖 CycloneDX 1.5 JSON SBOM 生成器与 AST 依赖实测校验器。

功能：
1. 直接从目标 ZIP 内读取 SKILL.md 元数据（并可选与 --skill-dir 交叉比对版本一致）；
2. 用 Python 标准库 `ast` 逐个解析 ZIP 内所有 `.py` 文件的 `import` / `from ... import`，
   与 `sys.stdlib_module_names` 及包内本地模块求差集，真正机器实测第三方依赖数量（发现非标准库依赖默认退出码 1）；
3. 输出符合 CycloneDX 1.5 规范的 JSON（`metadata.tools.components` 对象格式、SPDX 协议校验、支持 `SOURCE_DATE_EPOCH` 可复现构建、
   单文件解压体积上限防 zip 炸弹）并执行内置结构校验。
"""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import hashlib
import json
import os
import sys
import uuid
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from validate_skill import parse_frontmatter

MAX_ZIP_ENTRY_BYTES = 10_000_000
MAX_ZIP_TOTAL_BYTES = 50_000_000

KNOWN_SPDX_IDS = frozenset(
    {
        "MIT",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "MPL-2.0",
        "LGPL-2.1-only",
        "LGPL-3.0-only",
        "GPL-2.0-only",
        "GPL-3.0-only",
        "AGPL-3.0-only",
        "Unlicense",
        "CC0-1.0",
        "0BSD",
    }
)


def _read_zip_member_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    if info.file_size > MAX_ZIP_ENTRY_BYTES:
        raise ValueError(f"ZIP 条目 `{info.filename}` 超过最大允许体积 {MAX_ZIP_ENTRY_BYTES} B")
    with zf.open(info, "r") as fh:
        data = fh.read(MAX_ZIP_ENTRY_BYTES + 1)
    if len(data) > MAX_ZIP_ENTRY_BYTES:
        raise ValueError(f"ZIP 条目 `{info.filename}` 解压后超过最大允许体积 {MAX_ZIP_ENTRY_BYTES} B")
    return data


# 运行时零依赖技能允许导入的最小安全标准库白名单（显式拒绝 subprocess/pty/ctypes/pickle/marshal/multiprocessing/webbrowser/_posixsubprocess 等）
ALLOWED_RUNTIME_STDLIB_MODS = frozenset(
    {
        "__future__", "argparse", "ast", "base64", "collections", "datetime", "functools",
        "hashlib", "html", "io", "itertools", "json", "math", "os", "pathlib", "posixpath", "re",
        "secrets", "shlex", "shutil", "stat", "string", "sys", "tempfile", "textwrap",
        "time", "tokenize", "typing", "unicodedata", "urllib", "uuid", "warnings",
    }
)
_FORBIDDEN_RUNTIME_MODS = frozenset(
    {"subprocess", "pty", "multiprocessing", "ctypes", "runpy", "pickle", "marshal", "webbrowser", "_posixsubprocess", "importlib"}
)
_OS_EXEC_ATTRS_SBOM = frozenset({"system", "popen", "startfile"})


def _extract_imports_and_forbidden_calls(py_source: str, filename: str, *, enforce_stdlib_allowlist: bool = True) -> tuple[set[str], list[str]]:
    """AST 静态解析全部顶层/动态 import，采用白名单 + 反射禁令做语法级安全门禁（防误引入子进程/FFI/反序列化）。"""
    tree = ast.parse(py_source, filename=filename)
    imports: set[str] = set()
    forbidden: list[str] = []
    os_aliases: set[str] = {"os", "posix", "nt"}
    builtins_aliases: set[str] = {"builtins"}
    sys_aliases: set[str] = {"sys"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "__builtins__":
            forbidden.append(f"{filename}: 禁止访问 __builtins__ 反射绕过")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0].strip()
                if top:
                    imports.add(top)
                    local = alias.asname or top
                    if top in {"os", "posix", "nt"}:
                        os_aliases.add(local)
                    elif top == "builtins":
                        builtins_aliases.add(local)
                    elif top == "sys":
                        sys_aliases.add(local)
                    if top in _FORBIDDEN_RUNTIME_MODS or (top.startswith("_") and top != "__future__"):
                        forbidden.append(f"{filename}: 禁止导入 {top}")
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                top = node.module.split(".", 1)[0].strip()
                if top:
                    imports.add(top)
                    if any(a.name == "*" for a in node.names):
                        forbidden.append(f"{filename}: 禁止通配导入 from {node.module} import *")
                    if top in _FORBIDDEN_RUNTIME_MODS or (top.startswith("_") and top != "__future__"):
                        forbidden.append(f"{filename}: 禁止从 {top} 导入")
                    if top in {"os", "posix", "nt"}:
                        for a in node.names:
                            if a.name in _OS_EXEC_ATTRS_SBOM or a.name.startswith(("exec", "spawn", "posix_spawn")):
                                forbidden.append(f"{filename}: 禁止从 {top} 导入 {a.name}")
                    if top == "asyncio":
                        for a in node.names:
                            if a.name in {"create_subprocess_shell", "create_subprocess_exec"}:
                                forbidden.append(f"{filename}: 禁止导入 asyncio.{a.name}")
                    if top == "builtins":
                        for a in node.names:
                            if a.name in {"__import__", "exec", "eval"}:
                                forbidden.append(f"{filename}: 禁止从 builtins 导入 {a.name}")
                    if top == "sys":
                        for a in node.names:
                            if a.name == "modules":
                                forbidden.append(f"{filename}: 禁止从 sys 导入 modules 反射表")

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if node.attr in {
                "__import__", "create_subprocess_shell", "create_subprocess_exec",
                "__subclasses__", "f_builtins", "__dict__", "__globals__", "f_globals",
                "gi_frame", "cr_frame", "ag_frame", "__getattribute__", "__code__",
            }:
                forbidden.append(f"{filename}: 禁止访问 {node.attr}")
            elif node.attr == "modules" and isinstance(node.value, ast.Name) and node.value.id in sys_aliases:
                forbidden.append(f"{filename}: 禁止访问 sys.modules 反射表")
            elif isinstance(node.value, ast.Name):
                if node.value.id in os_aliases and (
                    node.attr in _OS_EXEC_ATTRS_SBOM or node.attr.startswith(("exec", "spawn", "posix_spawn"))
                ):
                    forbidden.append(f"{filename}: 禁止访问 {node.value.id}.{node.attr}")
                elif node.value.id in builtins_aliases and node.attr in {"exec", "eval", "__import__"}:
                    forbidden.append(f"{filename}: 禁止访问 {node.value.id}.{node.attr}")
            elif node.attr in _OS_EXEC_ATTRS_SBOM or node.attr.startswith(("execl", "execv", "spawn", "posix_spawn")):
                forbidden.append(f"{filename}: 禁止链式访问危险执行属性 .{node.attr}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id == "__import__":
                    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        top = node.args[0].value.split(".", 1)[0].strip()
                        imports.add(top)
                        if top in _FORBIDDEN_RUNTIME_MODS or top.startswith("_"):
                            forbidden.append(f"{filename}: 禁止动态 __import__({top!r})")
                    else:
                        forbidden.append(f"{filename}: 禁止非常量动态 __import__（无法静态认证零依赖）")
                elif node.func.id in {"exec", "eval", "vars", "globals", "locals"}:
                    forbidden.append(f"{filename}: 禁止调用 {node.func.id}()")
                elif node.func.id == "getattr" and node.args:
                    attr_arg = node.args[1] if len(node.args) >= 2 else None
                    if not (isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str)):
                        forbidden.append(f"{filename}: 禁止非常量 getattr() 动态反射")
                    else:
                        av = attr_arg.value
                        if (
                            av in _OS_EXEC_ATTRS_SBOM
                            or av in {"__import__", "exec", "eval", "modules"}
                            or av.startswith(("execl", "execv", "spawn", "posix_spawn"))
                        ):
                            forbidden.append(f"{filename}: 禁止通过 getattr(..., {av!r}) 反射执行")
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    top = node.args[0].value.split(".", 1)[0].strip()
                    imports.add(top)
                    if top in _FORBIDDEN_RUNTIME_MODS or top.startswith("_"):
                        forbidden.append(f"{filename}: 禁止动态 import_module({top!r})")
                else:
                    forbidden.append(f"{filename}: 禁止非常量动态 import_module（无法静态认证零依赖）")

    if enforce_stdlib_allowlist:
        std_known = set(sys.stdlib_module_names) | {"__future__"}
        for imp in sorted(imports):
            if imp in std_known and imp not in ALLOWED_RUNTIME_STDLIB_MODS and imp not in _FORBIDDEN_RUNTIME_MODS:
                forbidden.append(f"{filename}: 导入了非白名单标准库模块 `{imp}`（请人工复核后列入 ALLOWED_RUNTIME_STDLIB_MODS）")
    return imports, forbidden


def _build_timestamp_iso() -> str:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if raw:
        ts = dt.datetime.fromtimestamp(int(raw), tz=dt.timezone.utc)
    else:
        ts = dt.datetime.now(dt.timezone.utc)
    return ts.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def validate_cyclonedx_15_structure(sbom: dict[str, Any]) -> list[str]:
    """校验生成的 CycloneDX 1.5 文档关键字段与规范要求。"""
    errs: list[str] = []
    if sbom.get("bomFormat") != "CycloneDX":
        errs.append("bomFormat 必须为 CycloneDX")
    if sbom.get("specVersion") != "1.5":
        errs.append("specVersion 必须为 1.5")
    if not str(sbom.get("serialNumber") or "").startswith("urn:uuid:"):
        errs.append("serialNumber 必须符合 urn:uuid:* 格式")
    meta = sbom.get("metadata")
    if not isinstance(meta, dict):
        errs.append("缺少 metadata 对象")
    else:
        tools = meta.get("tools")
        if not isinstance(tools, dict) or not isinstance(tools.get("components"), list) or not tools["components"]:
            errs.append("CycloneDX 1.5 metadata.tools 必须为包含 components 数组的非空对象")
        comp = meta.get("component")
        if not isinstance(comp, dict) or not comp.get("bom-ref") or not comp.get("hashes"):
            errs.append("metadata.component 必须包含 bom-ref 与 hashes")
    comps = sbom.get("components")
    if not isinstance(comps, list) or not comps:
        errs.append("components 不能为空")
    else:
        for c in comps:
            if c.get("type") == "file":
                if "version" in c:
                    errs.append(f"file 组件不应携带包版本号：{c.get('name')}")
                if not c.get("hashes"):
                    errs.append(f"file 组件缺少 SHA-256 哈希：{c.get('name')}")
    deps = sbom.get("dependencies")
    if not isinstance(deps, list) or not deps or "ref" not in deps[0] or not isinstance(deps[0].get("dependsOn"), list):
        errs.append("dependencies 必须包含顶层 ref 与 dependsOn 列表")
    return errs


def build_cyclonedx_sbom(
    zip_path: Path,
    skill_dir: Path | None = None,
    *,
    allow_third_party: bool = False,
) -> dict[str, Any]:
    zip_bytes = zip_path.read_bytes()
    zip_sha256 = hashlib.sha256(zip_bytes).hexdigest()

    components: list[dict[str, Any]] = []
    py_sources: dict[str, str] = {}
    local_modules: set[str] = set()
    skill_md_from_zip: str | None = None

    total_uncompressed = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in sorted(zf.infolist(), key=lambda i: i.filename):
            if info.is_dir():
                continue
            raw = _read_zip_member_bounded(zf, info)
            total_uncompressed += len(raw)
            if total_uncompressed > MAX_ZIP_TOTAL_BYTES:
                raise ValueError(f"ZIP 总解压体积超过最大允许上限 {MAX_ZIP_TOTAL_BYTES} B")
            fsha = hashlib.sha256(raw).hexdigest()
            norm_name = info.filename.replace("\\", "/")
            if norm_name == "SKILL.md":
                skill_md_from_zip = raw.decode("utf-8")
            p = PurePosixPath(norm_name)
            if p.suffix.lower() == ".py":
                py_sources[norm_name] = raw.decode("utf-8")
                # 仅承认 scripts/ 下的 .py 为合法本地模块，防 templates/yaml.py 冒充本地模块绕过第三方检测
                if p.parts and p.parts[0] == "scripts":
                    local_modules.add(p.stem)
                    if p.name == "__init__.py" and len(p.parts) >= 2:
                        local_modules.add(p.parts[-2])
            components.append(
                {
                    "type": "file",
                    "name": norm_name,
                    "hashes": [{"alg": "SHA-256", "content": fsha}],
                    "properties": [{"name": "file:size_bytes", "value": str(len(raw))}],
                }
            )

    if skill_md_from_zip is None:
        raise ValueError(f"ZIP 包 `{zip_path.name}` 根目录缺少 SKILL.md，无法生成 SBOM")

    fm, _ = parse_frontmatter(skill_md_from_zip)
    name = fm.get("name") or zip_path.stem
    version = fm.get("version") or "0.0.0"
    license_raw = (fm.get("license") or "MIT").strip()
    author = fm.get("author") or "unknown"

    if skill_dir is not None:
        src_skill_md = (skill_dir / "SKILL.md").read_text(encoding="utf-8")
        src_fm, _ = parse_frontmatter(src_skill_md)
        if src_fm.get("version") != version or src_fm.get("name") != name:
            raise ValueError(
                f"ZIP 内 SKILL.md ({name}@{version}) 与源目录 ({src_fm.get('name')}@{src_fm.get('version')}) 不一致！"
            )

    # AST 实测 ZIP 内全部 Python 脚本的导入依赖（含动态 import_module / __import__）及禁用 subprocess 门禁
    stdlib_names = set(sys.stdlib_module_names) | {"__future__"}
    all_imports: set[str] = set()
    forbidden_calls: list[str] = []
    for py_name, py_src in sorted(py_sources.items()):
        imps, forb = _extract_imports_and_forbidden_calls(py_src, py_name)
        all_imports.update(imps)
        forbidden_calls.extend(forb)
    if forbidden_calls:
        raise RuntimeError(f"AST 安全门禁失败（运行时禁止子进程调用）：{'；'.join(forbidden_calls)}")
    third_party = sorted(all_imports - stdlib_names - local_modules)
    if third_party and not allow_third_party:
        raise RuntimeError(
            f"AST 依赖门禁失败：ZIP 内 Python 脚本导入了非标准库第三方依赖：{', '.join(third_party)}"
        )

    bom_ref = f"pkg:generic/{name}@{version}"
    for comp in components:
        comp["bom-ref"] = f"{bom_ref}#{comp['name']}"

    depends_on_refs: list[str] = []
    for dep in third_party:
        dep_ref = f"pkg:pypi/{dep}"
        depends_on_refs.append(dep_ref)
        components.append({"type": "library", "bom-ref": dep_ref, "name": dep, "hashes": []})

    license_entry = (
        {"license": {"id": license_raw}} if license_raw in KNOWN_SPDX_IDS else {"license": {"name": license_raw}}
    )

    sbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'{name}@{version}:{zip_sha256}')}",
        "version": 1,
        "metadata": {
            "timestamp": _build_timestamp_iso(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "repo-pick/tools/generate_sbom.py",
                        "version": version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": bom_ref,
                "name": name,
                "version": version,
                "author": author,
                "licenses": [license_entry],
                "hashes": [{"alg": "SHA-256", "content": zip_sha256}],
                "properties": [
                    {"name": "runtime:python_stdlib_baseline", "value": "python3-stdlib"},
                    {"name": "runtime:ast_scanned_python_files", "value": str(len(py_sources))},
                    {"name": "runtime:ast_verified_third_party_dependencies", "value": str(len(third_party))},
                    {"name": "artifact:filename", "value": zip_path.name},
                    {"name": "artifact:size_bytes", "value": str(len(zip_bytes))},
                ],
            },
        },
        "components": components,
        "dependencies": [{"ref": bom_ref, "dependsOn": depends_on_refs}],
    }

    schema_errs = validate_cyclonedx_15_structure(sbom)
    if schema_errs:
        raise ValueError(f"CycloneDX 1.5 结构校验失败：{'；'.join(schema_errs)}")
    return sbom


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(description="生成 WorkBuddy Skill ZIP 的 CycloneDX 1.5 SBOM（含 AST 零依赖实测校验）")
    parser.add_argument("--zip", required=True, dest="zip_path", help="目标 ZIP 文件路径")
    parser.add_argument("--skill-dir", help="可选：对照校验源 Skill 目录版本号一致")
    parser.add_argument("--out", required=True, help="输出 sbom.cdx.json 文件路径")
    parser.add_argument("--allow-third-party", action="store_true", help="允许记录第三方依赖而非失败退出")
    args = parser.parse_args(argv)

    try:
        sbom = build_cyclonedx_sbom(
            Path(args.zip_path),
            Path(args.skill_dir) if args.skill_dir else None,
            allow_third_party=args.allow_third_party,
        )
    except Exception as exc:
        print(f"[FAIL] SBOM 生成/校验失败：{exc}", file=sys.stderr)
        return 1

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    dep_cnt = len(sbom["dependencies"][0]["dependsOn"])
    print(f"[PASS] CycloneDX 1.5 SBOM 已生成并通过结构校验：{out_path}（内置文件 {len(sbom['components'])} 个，AST 实测第三方依赖 {dep_cnt} 个）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
