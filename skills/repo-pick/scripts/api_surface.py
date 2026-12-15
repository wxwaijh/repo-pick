#!/usr/bin/env python3
"""
api_surface.py — repo-pick v2.1.0 多语言入口公开 API 签名速览提取器（纯标准库，0 额外网络请求）。

覆盖语言与形态：
  - Python (.py)：AST 精准提取公开类/函数/async 函数及 __init__.py 重导出签名回填；
  - JS / TS (.js/.ts/.jsx/.tsx/.mjs/.cjs)：词法去注释状态机 + ESM/CJS/全局挂载提取；
  - 单文件 HTML (.html/.htm)：提取内联 <script> 块中的公开类/函数/window 挂载与外链脚本依赖；
  - Go (.go)：提取首字母大写的导出 func / 方法 / struct / interface；
  - Rust (.rs)：提取 pub fn / pub async fn / pub struct / pub enum / pub trait；
  - C# / Unity (.cs)：提取 public class / struct / interface / enum 与 public 方法（标注 MonoBehaviour 等基类）。
"""

from __future__ import annotations

import ast
import posixpath
import re
import warnings
from pathlib import Path
from typing import Any

from pick_guard import clean_rel_prefix

_MAX_SURFACE_CHARS = 250_000
_JS_EXTS = (".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx")
_HTML_EXTS = (".html", ".htm")
_REGEX_PREV_KEYWORDS = frozenset(
    {"return", "typeof", "void", "throw", "case", "of", "in", "delete", "new", "yield", "await", "else", "do"}
)

_JS_EXPORT_FUNC_RE = re.compile(
    r"(?ms)^[ \t]*export[ \t]+(?:default[ \t]+)?(?:async[ \t]+)?function\*?[ \t]+([A-Za-z_$][\w$]*)[ \t]*(?:<[^>\r\n]{1,120}>[ \t]*)?\(([^)]{0,240})\)"
)
_JS_EXPORT_DEFAULT_ANON_RE = re.compile(
    r"(?m)^[ \t]*export[ \t]+default[ \t]+(?:(async[ \t]+)?function\*?[ \t]*(?:<[^>\r\n]{1,120}>[ \t]*)?\(([^)\r\n]{0,160})\)|([A-Za-z_$][\w$]*)\b)"
)
_JS_EXPORT_CLASS_RE = re.compile(
    r"(?m)^[ \t]*export[ \t]+(?:default[ \t]+)?(?:abstract[ \t]+)?class[ \t]+([A-Za-z_$][\w$]*)"
)
_JS_EXPORT_VAR_RE = re.compile(
    r"(?m)^[ \t]*export[ \t]+(?:declare[ \t]+)?(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)[ \t]*(?::[^=\r\n]{1,120})?="
)
_JS_EXPORT_TYPE_RE = re.compile(
    r"(?m)^[ \t]*export[ \t]+(?:declare[ \t]+)?(?:interface|type|enum)[ \t]+([A-Za-z_$][\w$]*)"
)
_JS_EXPORT_NAMED_RE = re.compile(r"(?ms)^[ \t]*export[ \t]*\{([^}]{1,400})\}")
_JS_EXPORT_STAR_RE = re.compile(r"(?m)^[ \t]*export[ \t]+\*[ \t]+(?:as[ \t]+([A-Za-z_$][\w$]*)[ \t]+)?from[ \t]+['\"]([^'\"\r\n]{1,120})['\"]")
_JS_CJS_EXPORT_PROP_RE = re.compile(r"(?m)^[ \t]*(?:module\.)?exports\.([A-Za-z_$][\w$]*)[ \t]*=")
_JS_CJS_EXPORT_OBJ_RE = re.compile(
    r"(?m)^[ \t]*module\.exports[ \t]*=[ \t]*(?:([A-Za-z_$][\w$]*)|\{([^}]{1,260})\})"
)
_JS_GLOBAL_ATTACH_RE = re.compile(
    r"(?m)(?:^|[;\s])(window|globalThis|self|global|root)\.([A-Za-z_$][A-Za-z0-9_$]{1,40})[ \t]*="
)
_JS_TOPLEVEL_CLASS_RE = re.compile(r"(?m)^class[ \t]+([A-Za-z_$][\w$]*)\b")
_JS_TOPLEVEL_FUNC_RE = re.compile(
    r"(?m)^(?:async[ \t]+)?function\*?[ \t]+([A-Za-z_$][\w$]*)[ \t]*(?:<[^>\r\n]{1,120}>[ \t]*)?\(([^)\r\n]{0,160})\)"
)

_HTML_SCRIPT_OPEN_RE = re.compile(r"""(?is)<script(?=[\s>])((?:"[^"]{0,600}"|'[^']{0,600}'|[^>]){0,1200})>""")
_HTML_SRC_ATTR_RE = re.compile(
    r"""(?i)(?:^|[\s])src[ \t]*=[ \t]*(?:"([^"\r\n]{1,400})"|'([^'\r\n]{1,400})'|([^\s"'=<>`]{1,400}))"""
)

_GO_TYPE_RE = re.compile(r"(?m)^type[ \t]+([A-Z][A-Za-z0-9_]*)[ \t]+(struct|interface)\b")
_GO_FUNC_RE = re.compile(
    r"(?m)^func[ \t]+(?:\([ \t]*[A-Za-z_][\w]*[ \t]+\*?([A-Z][A-Za-z0-9_]*)[ \t]*\)[ \t]+)?([A-Z][A-Za-z0-9_]*)[ \t]*(?:\[[^\]\r\n]{1,80}\][ \t]*)?\(([^)\r\n]{0,180})\)"
)

_RUST_TYPE_RE = re.compile(r"(?m)^[ \t]*pub[ \t]+(struct|enum|trait)[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b")
_RUST_FN_RE = re.compile(
    r"(?m)^[ \t]*pub[ \t]+(?:async[ \t]+)?fn[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?:<[^>\r\n]{1,80}>[ \t]*)?\(([^)\r\n]{0,180})\)"
)

_CS_TYPE_RE = re.compile(
    r"(?m)^[ \t]*public[ \t]+(?:(?:static|abstract|sealed|partial|readonly)[ \t]+)*(class|struct|interface|enum)[ \t]+([A-Za-z_][A-Za-z0-9_]*)(?:[ \t]*:[ \t]*([A-Za-z_][A-Za-z0-9_., \t]{0,60}))?"
)
_CS_METHOD_RE = re.compile(
    r"(?m)^[ \t]*public[ \t]+(?:(?:static|virtual|override|async|extern|new)[ \t]+)*[A-Za-z_][A-Za-z0-9_<>\[\]?,. \t]{0,48}[ \t]+([A-Z][A-Za-z0-9_]*)[ \t]*\(([^)\r\n]{0,180})\)"
)
_CS_CONTROL_WORDS = frozenset({"if", "for", "foreach", "while", "switch", "catch", "lock", "using", "return"})


def parse_py_ast_quiet(src: str, filename: str) -> ast.AST:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        return ast.parse(src, filename=filename)


def is_type_checking_guard(test: ast.expr) -> bool:
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return False


def strip_js_comments(code: str, *, mask_templates: bool = False) -> str:
    """
    O(n) 单趟 JS/TS/C 风格词法状态机：
      - 准确剥离 // 与 /* */ 注释；
      - 识别正则字面量 /.../（含字符类 [...]），避免 /`{3,}/ 或 /^\\/\\*/ 吞噬后续代码；
      - 维护模板字符串 ${ ... } 嵌套花括号栈，避免 `${"a`b"}` 反向翻转模板状态。
    """
    out: list[str] = []
    i = 0
    n = len(code)
    state = "code"
    tpl_brace_stack: list[int] = []
    prev_sig_ch = ""
    last_sig_ch = ""
    last_word = ""

    def _can_start_regex() -> bool:
        if not last_sig_ch:
            return True
        if (prev_sig_ch == "+" and last_sig_ch == "+") or (prev_sig_ch == "-" and last_sig_ch == "-"):
            return False
        if last_sig_ch in "(=,[!&|?:;{~+-*%^<>":
            return True
        if last_sig_ch == "}" and last_word in {"", "else", "do"}:
            return True
        if last_word in _REGEX_PREV_KEYWORDS:
            return True
        return False

    while i < n:
        ch = code[i]
        if state == "code":
            if ch == "/" and i + 1 < n and code[i + 1] == "/":
                i += 2
                while i < n and code[i] not in "\r\n":
                    i += 1
                continue
            if ch == "/" and i + 1 < n and code[i + 1] == "*":
                i += 2
                out.append(" ")
                while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
                    if code[i] == "\n":
                        out.append("\n")
                    i += 1
                i = min(n, i + 2)
                continue
            if ch == "/" and _can_start_regex():
                j = i + 1
                in_cc = False
                closed_re = False
                while j < n and code[j] not in "\r\n":
                    c2 = code[j]
                    if c2 == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if c2 == "[":
                        in_cc = True
                    elif c2 == "]":
                        in_cc = False
                    elif c2 == "/" and not in_cc:
                        closed_re = True
                        j += 1
                        while j < n and code[j].isalpha():
                            j += 1
                        break
                    j += 1
                if closed_re:
                    out.append(" " if mask_templates else code[i:j])
                    last_sig_ch = "/"
                    last_word = ""
                    i = j
                    continue
            if ch == "'":
                state = "sq"
                out.append(ch)
                last_sig_ch = "'"
                last_word = ""
                i += 1
                continue
            if ch == '"':
                state = "dq"
                out.append(ch)
                last_sig_ch = '"'
                last_word = ""
                i += 1
                continue
            if ch == "`":
                state = "tpl"
                out.append(" " if mask_templates else ch)
                last_sig_ch = "`"
                last_word = ""
                i += 1
                continue
            if tpl_brace_stack:
                if ch == "{":
                    tpl_brace_stack[-1] += 1
                elif ch == "}":
                    tpl_brace_stack[-1] -= 1
                    if tpl_brace_stack[-1] == 0:
                        tpl_brace_stack.pop()
                        state = "tpl"
                        out.append(" " if mask_templates else ch)
                        i += 1
                        continue
            out.append(ch)
            if ch.isalnum() or ch in "_$":
                if i == 0 or not (code[i - 1].isalnum() or code[i - 1] in "_$"):
                    last_word = ch
                else:
                    last_word += ch
                prev_sig_ch = last_sig_ch
                last_sig_ch = ch
            elif not ch.isspace():
                prev_sig_ch = last_sig_ch
                last_sig_ch = ch
                last_word = ""
            i += 1
        elif state in {"sq", "dq"}:
            quote = "'" if state == "sq" else '"'
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(code[i + 1])
                i += 2
                continue
            if ch == quote or ch in "\r\n":
                state = "code"
            i += 1
        else:
            if ch == "\\" and i + 1 < n:
                out.append(" " if mask_templates else code[i : i + 2])
                i += 2
                continue
            if ch == "$" and i + 1 < n and code[i + 1] == "{":
                tpl_brace_stack.append(1)
                state = "code"
                last_sig_ch = "{"
                last_word = ""
                out.append("  " if mask_templates else "${")
                i += 2
                continue
            if ch == "`":
                out.append(" " if mask_templates else ch)
                state = "code"
                i += 1
                continue
            out.append(("\n" if ch == "\n" else " ") if mask_templates else ch)
            i += 1
    return "".join(out)


def _clean_js_params(raw_params: str) -> str:
    """仅保留形参标识符（剥离默认表达式与类型注解，杜绝默认字符串参数注入原文）。"""
    out: list[str] = []
    depth = 0
    buf: list[str] = []
    parts: list[str] = []
    for ch in raw_params:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>" and depth > 0:
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))
    for p in parts:
        seg = p.split("=", 1)[0].split(":", 1)[0].strip()
        if not seg:
            continue
        m = re.match(r"^(\.\.\.)?([A-Za-z_$][\w$]*)\??$", seg)
        if m:
            out.append((m.group(1) or "") + m.group(2))
        elif seg.startswith(("{", "[")):
            out.append("opts")
        if len(out) >= 6:
            out.append("...")
            break
    return ", ".join(out)


def _clean_typed_params(raw_params: str, *, mode: str) -> str:
    """清洗 Go / Rust / C# 形参，仅保留干净标识符，防止注释/字符串默认值污染签名。"""
    out: list[str] = []
    truncated = False
    for chunk in raw_params.split(","):
        seg = chunk.split("=", 1)[0].strip()
        if not seg:
            continue
        item = ""
        if mode == "rust":
            norm_self = " ".join(seg.split())
            if norm_self in {"self", "&self", "&mut self", "mut self"}:
                item = norm_self
            else:
                left = seg.split(":", 1)[0].strip()
                left = re.sub(r"^mut\s+", "", left)
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", left):
                    item = left
        elif mode == "go":
            tokens = seg.split()
            if tokens and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tokens[0]):
                item = tokens[0]
        else:  # csharp
            tokens = [t for t in seg.split() if t not in {"ref", "out", "in", "params", "this"}]
            if tokens and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tokens[-1]):
                item = tokens[-1]
        if item:
            if len(out) >= 6:
                truncated = True
                break
            out.append(item)
    if truncated:
        out.append("...")
    return ", ".join(out)


def _format_py_args(args: ast.arguments) -> str:
    parts: list[str] = []
    for a in list(getattr(args, "posonlyargs", [])) + list(args.args):
        parts.append(a.arg)
    if args.vararg:
        parts.append(f"*{args.vararg.arg}")
    for a in args.kwonlyargs:
        parts.append(a.arg)
    if args.kwarg:
        parts.append(f"**{args.kwarg.arg}")
    if len(parts) > 6:
        return ", ".join(parts[:6]) + ", ..."
    return ", ".join(parts)


def _extract_str_list_elts(node: ast.AST) -> list[str]:
    if isinstance(node, (ast.List, ast.Tuple)):
        return [
            elt.value.strip()
            for elt in node.elts
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value.strip()
        ]
    return []


def extract_html_inline_scripts(html_code: str) -> tuple[str, list[str]]:
    """O(n) 非回溯提取单文件 HTML 内的内联 <script> 合并脚本及外部 <script src="..."> 依赖列表（防未闭合标签 ReDoS）。"""
    inline_blocks: list[str] = []
    external_srcs: list[str] = []
    low_html = html_code.lower()
    pos = 0
    seen_tags = 0
    while seen_tags < 200:
        m = _HTML_SCRIPT_OPEN_RE.search(html_code, pos)
        if not m:
            break
        seen_tags += 1
        attrs = m.group(1) or ""
        end_idx = low_html.find("</script>", m.end())
        sm = _HTML_SRC_ATTR_RE.search(attrs)
        src_val = (sm.group(1) or sm.group(2) or sm.group(3) or "").strip() if sm else ""
        if end_idx == -1:
            if src_val and src_val not in external_srcs:
                external_srcs.append(src_val)
            else:
                tail = html_code[m.end() :].strip()
                if tail:
                    inline_blocks.append(tail)
            break
        body = html_code[m.end() : end_idx]
        pos = end_idx + 9
        if src_val:
            if src_val not in external_srcs:
                external_srcs.append(src_val)
        elif body.strip():
            inline_blocks.append(body)
    return "\n\n".join(inline_blocks), external_srcs


def _extract_js_surface(code: str, max_items: int) -> list[dict[str, str]]:
    clean = strip_js_comments(code, mask_templates=True)
    items: list[dict[str, str]] = []
    seen_names: set[str] = set()

    def _push(kind: str, name: str, signature: str) -> None:
        if len(items) >= max_items or not name or name in seen_names:
            return
        seen_names.add(name)
        items.append({"kind": kind, "name": name, "signature": signature, "doc": ""})

    for m in _JS_EXPORT_CLASS_RE.finditer(clean):
        _push("class", m.group(1), f"export class {m.group(1)}")
    for m in _JS_EXPORT_FUNC_RE.finditer(clean):
        params = _clean_js_params(m.group(2))
        _push("function", m.group(1), f"export function {m.group(1)}({params})")
    for m in _JS_EXPORT_DEFAULT_ANON_RE.finditer(clean):
        if m.group(2) is not None:
            params = _clean_js_params(m.group(2))
            _push("function", "default", f"export default function({params})")
        elif m.group(3) and m.group(3) not in {"function", "async", "class", "abstract"}:
            _push("export", m.group(3), f"export default {m.group(3)}")
    for m in _JS_EXPORT_VAR_RE.finditer(clean):
        _push("export", m.group(1), f"export const {m.group(1)}")
    for m in _JS_EXPORT_TYPE_RE.finditer(clean):
        _push("type", m.group(1), f"export type {m.group(1)}")
    for m in _JS_EXPORT_NAMED_RE.finditer(clean):
        for chunk in m.group(1).split(","):
            tok = chunk.strip().split()[-1] if chunk.strip() else ""
            if re.fullmatch(r"[A-Za-z_$][\w$]*", tok):
                _push("export", tok, f"export {{ {tok} }}")
    for m in _JS_EXPORT_STAR_RE.finditer(clean):
        ns = m.group(1)
        src_m = m.group(2)
        lbl = f"export * as {ns} from '{src_m}'" if ns else f"export * from '{src_m}'"
        _push("re_export", ns or src_m, lbl)
    for m in _JS_CJS_EXPORT_PROP_RE.finditer(clean):
        _push("export", m.group(1), f"exports.{m.group(1)}")
    for m in _JS_CJS_EXPORT_OBJ_RE.finditer(clean):
        if m.group(1):
            _push("export", m.group(1), f"module.exports = {m.group(1)}")
        elif m.group(2):
            for chunk in m.group(2).split(","):
                key = chunk.strip().split(":", 1)[0].strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", key):
                    _push("export", key, f"module.exports.{key}")
    if not items and not re.search(r"(?m)^\s*export\b", clean):
        for m in _JS_GLOBAL_ATTACH_RE.finditer(clean):
            _push("global", m.group(2), f"{m.group(1)}.{m.group(2)}")
        for m in _JS_TOPLEVEL_CLASS_RE.finditer(clean):
            _push("class", m.group(1), f"class {m.group(1)}")
        for m in _JS_TOPLEVEL_FUNC_RE.finditer(clean):
            if not m.group(1).startswith("_"):
                params = _clean_js_params(m.group(2))
                _push("function", m.group(1), f"function {m.group(1)}({params})")
    return items


def _extract_py_surface(
    rel_path: str,
    code: str,
    max_items: int,
    code_cache: dict[str, str] | None,
) -> list[dict[str, str]]:
    try:
        tree = parse_py_ast_quiet(code, rel_path)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []

    dunder_all: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "__all__":
                    dunder_all.extend(_extract_str_list_elts(node.value))
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and node.target.id == "__all__" and node.value is not None:
                dunder_all.extend(_extract_str_list_elts(node.value))
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name) and node.target.id == "__all__":
                dunder_all.extend(_extract_str_list_elts(node.value))
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            fn = node.value.func
            if (
                isinstance(fn, ast.Attribute)
                and fn.attr == "extend"
                and isinstance(fn.value, ast.Name)
                and fn.value.id == "__all__"
                and node.value.args
            ):
                dunder_all.extend(_extract_str_list_elts(node.value.args[0]))

    is_pkg_init = Path(rel_path).name == "__init__.py"
    rel_dir = posixpath.dirname(clean_rel_prefix(rel_path))
    raw_defs: list[dict[str, str]] = []
    reexports: list[dict[str, Any]] = []

    def _collect_top_nodes(stmts: list[ast.stmt]) -> list[ast.stmt]:
        flat: list[ast.stmt] = []
        for st in stmts:
            flat.append(st)
            if isinstance(st, ast.Try):
                flat.extend(st.body)
                for h in st.handlers:
                    flat.extend(h.body)
            elif isinstance(st, ast.If) and not is_type_checking_guard(st.test):
                flat.extend(st.body)
                flat.extend(st.orelse)
            elif isinstance(st, ast.If):
                flat.extend(st.orelse)
        return flat

    for node in _collect_top_nodes(tree.body):
        if isinstance(node, ast.ClassDef):
            if node.name.startswith("_") and node.name not in dunder_all:
                continue
            methods = [
                sub.name
                for sub in node.body
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef))
                and (not sub.name.startswith("_") or sub.name == "__init__")
            ]
            m_hint = f" ({', '.join(methods[:4])}{'...' if len(methods) > 4 else ''})" if methods else ""
            doc = (ast.get_docstring(node) or "").strip().splitlines()
            raw_defs.append(
                {
                    "kind": "class",
                    "name": node.name,
                    "signature": f"class {node.name}{m_hint}",
                    "doc": doc[0].strip()[:100] if doc else "",
                }
            )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("_") and node.name not in dunder_all:
                continue
            prefix = "async def " if isinstance(node, ast.AsyncFunctionDef) else "def "
            sig = f"{prefix}{node.name}({_format_py_args(node.args)})"
            doc = (ast.get_docstring(node) or "").strip().splitlines()
            raw_defs.append(
                {
                    "kind": "function",
                    "name": node.name,
                    "signature": sig,
                    "doc": doc[0].strip()[:100] if doc else "",
                }
            )
        elif isinstance(node, ast.ImportFrom) and (is_pkg_init or dunder_all):
            mod_src = ("." * node.level) + (node.module or "")
            for alias in node.names:
                if alias.name == "*":
                    continue
                pub_name = alias.asname or alias.name
                if not is_pkg_init and pub_name not in dunder_all:
                    continue
                if pub_name.startswith("_") and pub_name not in dunder_all:
                    continue
                reexports.append(
                    {
                        "kind": "re_export",
                        "name": pub_name,
                        "orig_name": alias.name,
                        "mod_hint": (node.module or "").split(".")[-1] if node.module else "",
                        "level": node.level,
                        "signature": f"from {mod_src} import {pub_name}",
                        "doc": "",
                    }
                )

    cached_by_path: dict[str, dict[str, dict[str, str]]] = {}
    if reexports and code_cache:
        for cpath, csrc in code_cache.items():
            cnorm = clean_rel_prefix(cpath)
            if cnorm == clean_rel_prefix(rel_path) or not cnorm.endswith(".py") or Path(cnorm).name == "setup.py" or not csrc or len(csrc) > _MAX_SURFACE_CHARS:
                continue
            sub_map: dict[str, dict[str, str]] = {}
            for sub_api in extract_public_api_surface(cnorm, csrc, max_items=24, code_cache=None):
                if sub_api["kind"] in {"class", "function"}:
                    sub_map.setdefault(sub_api["name"], sub_api)
            if sub_map:
                cached_by_path[cnorm] = sub_map

    resolved_reexports: list[dict[str, str]] = []
    for rx in reexports:
        matched_api: dict[str, str] | None = None
        orig_nm = str(rx["orig_name"])
        mod_hint = str(rx["mod_hint"])
        if cached_by_path and mod_hint:
            preferred_paths = [
                posixpath.join(rel_dir, f"{mod_hint}.py") if rel_dir else f"{mod_hint}.py",
                posixpath.join(rel_dir, mod_hint, "__init__.py") if rel_dir else f"{mod_hint}/__init__.py",
            ]
            for pp in preferred_paths:
                if pp in cached_by_path and orig_nm in cached_by_path[pp]:
                    matched_api = dict(cached_by_path[pp][orig_nm])
                    break
            if matched_api is None:
                for cnorm, smap in cached_by_path.items():
                    if Path(cnorm).stem == mod_hint and orig_nm in smap:
                        matched_api = dict(smap[orig_nm])
                        break
        if matched_api is not None:
            matched_api["name"] = str(rx["name"])
            resolved_reexports.append(matched_api)
        else:
            resolved_reexports.append({"kind": "re_export", "name": str(rx["name"]), "signature": str(rx["signature"]), "doc": ""})

    combined = raw_defs + resolved_reexports
    if dunder_all:
        order = {n: i for i, n in enumerate(dunder_all)}
        filtered = [x for x in combined if x["name"] in order]
        if filtered:
            combined = filtered
        combined.sort(key=lambda x: (0 if x["name"] in order else 1, order.get(x["name"], 9999)))

    items: list[dict[str, str]] = []
    seen_names: set[str] = set()
    for d in combined:
        if d["name"] not in seen_names:
            seen_names.add(d["name"])
            items.append(d)
            if len(items) >= max_items:
                break
    if not items and dunder_all:
        for name in dunder_all[:max_items]:
            if name not in seen_names:
                seen_names.add(name)
                items.append({"kind": "export", "name": name, "signature": f"__all__:{name}", "doc": ""})
    return items


def _extract_go_surface(code: str, max_items: int) -> list[dict[str, str]]:
    clean = strip_js_comments(code, mask_templates=False)
    items: list[dict[str, str]] = []
    seen: set[str] = set()
    for m in _GO_TYPE_RE.finditer(clean):
        name, kind = m.group(1), m.group(2)
        if name not in seen and len(items) < max_items:
            seen.add(name)
            items.append({"kind": kind, "name": name, "signature": f"type {name} {kind}", "doc": ""})
    for m in _GO_FUNC_RE.finditer(clean):
        recv, fn_name, raw_params = m.group(1), m.group(2), m.group(3)
        key = f"{recv}.{fn_name}" if recv else fn_name
        if key not in seen and len(items) < max_items:
            seen.add(key)
            params = _clean_typed_params(raw_params, mode="go")
            sig = f"func ({recv}) {fn_name}({params})" if recv else f"func {fn_name}({params})"
            items.append({"kind": "function", "name": key, "signature": sig, "doc": ""})
    return items


def _extract_rust_surface(code: str, max_items: int) -> list[dict[str, str]]:
    clean = strip_js_comments(code, mask_templates=False)
    items: list[dict[str, str]] = []
    seen: set[str] = set()
    for m in _RUST_TYPE_RE.finditer(clean):
        kind, name = m.group(1), m.group(2)
        if name not in seen and len(items) < max_items:
            seen.add(name)
            items.append({"kind": kind, "name": name, "signature": f"pub {kind} {name}", "doc": ""})
    for m in _RUST_FN_RE.finditer(clean):
        name, raw_params = m.group(1), m.group(2)
        if name not in seen and len(items) < max_items:
            seen.add(name)
            params = _clean_typed_params(raw_params, mode="rust")
            items.append({"kind": "function", "name": name, "signature": f"pub fn {name}({params})", "doc": ""})
    return items


def _extract_csharp_surface(code: str, max_items: int) -> list[dict[str, str]]:
    clean = strip_js_comments(code, mask_templates=False)
    items: list[dict[str, str]] = []
    seen: set[str] = set()
    for m in _CS_TYPE_RE.finditer(clean):
        kind, name, bases = m.group(1), m.group(2), (m.group(3) or "").strip()
        if name not in seen and len(items) < max_items:
            seen.add(name)
            base_hint = f" : {bases.split(',')[0].strip()}" if bases else ""
            items.append({"kind": kind, "name": name, "signature": f"public {kind} {name}{base_hint}", "doc": ""})
    for m in _CS_METHOD_RE.finditer(clean):
        name, raw_params = m.group(1), m.group(2)
        if name.lower() in _CS_CONTROL_WORDS or name in seen or len(items) >= max_items:
            continue
        seen.add(name)
        params = _clean_typed_params(raw_params, mode="csharp")
        items.append({"kind": "function", "name": name, "signature": f"public {name}({params})", "doc": ""})
    return items


def extract_public_api_surface(
    rel_path: str,
    code: str,
    *,
    max_items: int = 16,
    code_cache: dict[str, str] | None = None,
) -> list[dict[str, str]]:
    """
    零额外网络请求：从已拉取的入口源码中提炼公开 API 签名速览。
    支持 Python / JS-TS / 单文件 HTML(<script>) / Go / Rust / C#。
    """
    if not code or "\x00" in code or len(code) > _MAX_SURFACE_CHARS:
        return []
    suffix = Path(rel_path).suffix.lower()
    if suffix == ".py":
        return _extract_py_surface(rel_path, code, max_items, code_cache)
    if suffix in _JS_EXTS:
        return _extract_js_surface(code, max_items)
    if suffix in _HTML_EXTS:
        inline_js, _ = extract_html_inline_scripts(code)
        if not inline_js.strip():
            return []
        return _extract_js_surface(inline_js, max_items)
    if suffix == ".go":
        return _extract_go_surface(code, max_items)
    if suffix == ".rs":
        return _extract_rust_surface(code, max_items)
    if suffix == ".cs":
        return _extract_csharp_surface(code, max_items)
    return []
