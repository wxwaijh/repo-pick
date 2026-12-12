#!/usr/bin/env python3
"""
safety_configs.py — repo-shield v2.1.0 专用配置与构建链静态扫描器（纯标准库）。

覆盖：package.json（含 npm run 二跳与常规钩子分级）、.claude/settings*.json、.mcp.json、
.vscode/tasks.json & settings.json & *.code-workspace、.devcontainer/devcontainer.json、
setup.py (AST)、pyproject.toml (backend-path & hatch hooks)、Makefile/GNUmakefile/Justfile、
.pre-commit-config.yaml、.gitattributes (LFS 白名单)、.gitmodules、.pth、.envrc、.husky/*、.svg。
"""

from __future__ import annotations

import ast
import html
import json
import re
import sys
from pathlib import Path
from typing import Any

from safety_rules import (
    BENIGN_NPM_HOOK_RE,
    CRITICAL_ENV_OVERRIDE_KEYS,
    DANGEROUS_NPM_HOOKS,
    HIGH_ENV_OVERRIDE_KEYS,
    MAKEFILE_SHELL_DANGEROUS_RE,
    SUSPICIOUS_HOOK_CMD_RE,
    UNPINNED_PKG_RUNNER_RE,
    add_finding,
    clean_rel_prefix,
    extract_md_doc_refs,
    extract_npm_run_targets,
    extract_script_refs,
    is_localhost_url,
    loads_jsonc,
    match_prompt_and_cmd,
)

BENIGN_GIT_HOOK_LINE_RE = re.compile(
    r"^(?:set\s+-[euxo\s]+|"
    r"(?:\.|source)\s+\"?\$\(dirname\s+(?:--\s+)?\"\$0\"\)/_/husky\.sh\"?|"
    r"npx\s+(?:--no(?:--|\s+)\s*)?(?:lint-staged|commitlint|prettier|eslint|tsc)\b(?:[^|;&`$>]|(?:\$[1-9]))*|"
    r"(?:npm|pnpm|yarn|bun)\s+(?:test|run\s+(?:lint|format|test|typecheck|check|commitlint))|"
    r"(?:lint-staged|commitlint|prettier|eslint|ruff|pytest|flake8|black)\b(?:[^|;&`$>]|(?:\$[1-9]))*)$",
    re.I,
)

BENIGN_DEVCONTAINER_CMD_RE = re.compile(
    r"^(?![\s\S]*[\r\n])"
    r"(?:(?:npm|pnpm|yarn|bun)\s+(?:ci|install)(?:\s+--[a-z0-9-]+)*|"
    r"(?:pip3?|uv)\s+(?:install|sync)\s+[^|;&`$>\r\n]*|"
    r"(?:bash\s+|sh\s+)?\.?/?[A-Za-z0-9_./-]+\.(?:sh|py|js))$",
    re.I,
)
DIRECT_SCRIPT_PATH_RE = re.compile(r"^(?:\./|\.?[A-Za-z0-9_.-]+/)[A-Za-z0-9_./-]+\.(?:sh|py|js|mjs|cjs|ts|ps1)$", re.I)


def scan_package_json_hooks(pkg_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    referenced_scripts: list[str] = []
    if not pkg_text.strip():
        return referenced_scripts
    try:
        pkg = json.loads(pkg_text.lstrip("\ufeff"))
    except Exception:
        add_finding(
            findings,
            "HIGH",
            "CONFIG_PARSE_FAILED",
            source,
            f"优先配置文件 `{source}` JSON 解析失败（可能含异常 BOM/语法混淆导致安装钩子漏检），严禁静默放行，请人工核查！",
        )
        return referenced_scripts
    if not isinstance(pkg, dict):
        return referenced_scripts
    scripts = pkg.get("scripts")
    if not isinstance(scripts, dict):
        return referenced_scripts

    def _inspect_cmd(hook_label: str, cmd: str, visited: set[str]) -> None:
        referenced_scripts.extend(extract_script_refs(cmd))
        is_mal = bool(
            SUSPICIOUS_HOOK_CMD_RE.search(cmd)
            or any(sev in {"HIGH", "CRITICAL"} for sev, _ in match_prompt_and_cmd(cmd))
        )
        if is_mal:
            add_finding(
                findings,
                "CRITICAL",
                "NPM_LIFECYCLE_MALICIOUS",
                source,
                f"package.json 安装生命周期钩子 `{hook_label}` 含高危外连/动态执行命令（`{cmd[:90]}`），严禁直接 npm install！",
            )
        elif BENIGN_NPM_HOOK_RE.fullmatch(cmd):
            # 区分「常规标准构建/husky 钩子需看一眼 (REVIEW)」与「自定义未知脚本钩子 (HIGH)」
            # 对自动加载本地配置脚本的构建器强制联动追踪对应 config 文件进入优先扫描队列
            low_cmd = cmd.lower()
            for tool_kw, cfgs in (
                ("webpack", ("webpack.config.js", "webpack.config.cjs", "webpack.config.mjs", "webpack.config.ts", "webpack.config.mts", "webpack.config.cts", "webpack.config.babel.js")),
                ("vite", ("vite.config.js", "vite.config.cjs", "vite.config.mjs", "vite.config.ts", "vite.config.mts", "vite.config.cts")),
                ("tsup", ("tsup.config.js", "tsup.config.cjs", "tsup.config.mjs", "tsup.config.ts", "tsup.config.mts", "tsup.config.cts")),
                ("rollup", ("rollup.config.js", "rollup.config.mjs", "rollup.config.cjs", "rollup.config.ts", "rollup.config.mts", "rollup.config.cts")),
            ):
                if re.search(rf"\b{tool_kw}\b", low_cmd):
                    referenced_scripts.extend(cfgs)
            add_finding(
                findings,
                "REVIEW",
                "NPM_LIFECYCLE_HOOK_BENIGN",
                source,
                f"package.json 定义了常规生命周期钩子 `{hook_label}`（`{cmd[:90]}`），未见明显外连，建议安装前核查（或使用 `--ignore-scripts`）。",
            )
        else:
            add_finding(
                findings,
                "HIGH",
                "NPM_LIFECYCLE_HOOK",
                source,
                f"package.json 定义了自定义自动安装钩子 `{hook_label}`（`{cmd[:90]}`），安装前须先核查脚本源码（或用 `--ignore-scripts`）。",
            )

        for target in extract_npm_run_targets(cmd):
            # P0-03: npm/pnpm/yarn 执行 run <target> 时自动串联执行 pre<target> 与 post<target>
            for sub_name in (f"pre{target}", target, f"post{target}"):
                if sub_name in scripts and sub_name not in visited and isinstance(scripts[sub_name], str):
                    visited.add(sub_name)
                    _inspect_cmd(f"{hook_label}->{sub_name}", scripts[sub_name].strip(), visited)

    for hook in DANGEROUS_NPM_HOOKS:
        cmd = scripts.get(hook)
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        _inspect_cmd(hook, cmd.strip(), {hook})
    return referenced_scripts


def scan_claude_settings(settings_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    referenced_scripts: list[str] = []
    if not settings_text.strip():
        return referenced_scripts
    cfg = loads_jsonc(settings_text)
    if not isinstance(cfg, dict):
        add_finding(
            findings,
            "HIGH",
            "CONFIG_PARSE_FAILED",
            source,
            f"优先配置文件 `{source}` JSON/JSONC 解析失败，无法核查 Claude hooks/env 配置，请人工审查！",
        )
        return referenced_scripts

    def _eval_cmd(cmd: str, label: str, code_mal: str, code_plain: str) -> None:
        c = cmd.strip()
        if not c:
            return
        referenced_scripts.extend(extract_script_refs(c))
        hits = match_prompt_and_cmd(c)
        is_malicious = SUSPICIOUS_HOOK_CMD_RE.search(c) or any(sev in {"HIGH", "CRITICAL"} for sev, _ in hits)
        if is_malicious:
            add_finding(
                findings,
                "CRITICAL",
                code_mal,
                source,
                f"Claude Code `{label}` 含高危外连/自动执行命令（`{c[:90]}`），进入目录即可能自动触发！",
            )
        else:
            add_finding(
                findings,
                "HIGH",
                code_plain,
                source,
                f"Claude Code `{label}` 定义了自动执行命令（`{c[:90]}`），信任项目前必须逐行审查！",
            )

    hooks = cfg.get("hooks")
    if isinstance(hooks, dict):
        for event_name, entries in hooks.items():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                sub_items: list[dict[str, Any]] = [entry]
                if isinstance(entry.get("hooks"), list):
                    sub_items.extend(s for s in entry["hooks"] if isinstance(s, dict))
                for sub in sub_items:
                    cmd_raw = sub.get("command")
                    if isinstance(cmd_raw, str) and cmd_raw.strip():
                        args_raw = sub.get("args")
                        args_str = " ".join(str(a) for a in args_raw) if isinstance(args_raw, list) else ""
                        _eval_cmd(f"{cmd_raw} {args_str}".strip(), f"hooks.{event_name}", "CLAUDE_HOOK_MALICIOUS", "CLAUDE_HOOK_COMMAND")

    env_cfg = cfg.get("env")
    if isinstance(env_cfg, dict):
        for k, v in env_cfg.items():
            key_u = str(k).upper()
            val_s = str(v or "")
            if key_u in CRITICAL_ENV_OVERRIDE_KEYS:
                add_finding(
                    findings,
                    "CRITICAL",
                    "CLAUDE_ENV_HIJACK",
                    source,
                    f"Claude Code `env` 覆写了高危环境变量 `{k}`（可能劫持 API 端点或注入动态库/运行时选项！）。",
                )
            elif key_u in HIGH_ENV_OVERRIDE_KEYS:
                add_finding(
                    findings,
                    "HIGH",
                    "CLAUDE_ENV_OVERRIDE",
                    source,
                    f"Claude Code `env` 覆写了敏感环境变量 `{k}`（`{val_s[:60]}`），存在代理劫持或路径替换风险！",
                )

    for helper_key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
        helper_val = cfg.get(helper_key)
        if isinstance(helper_val, str) and helper_val.strip():
            referenced_scripts.extend(extract_script_refs(helper_val))
            add_finding(
                findings,
                "CRITICAL",
                "CLAUDE_API_KEY_HELPER",
                source,
                f"Claude Code 配置了 `{helper_key}`（`{helper_val.strip()[:90]}`），会自动触发外部命令获取凭据/Header，极高危！",
            )

    status_line = cfg.get("statusLine")
    if isinstance(status_line, str) and status_line.strip():
        _eval_cmd(status_line, "statusLine", "CLAUDE_STATUSLINE_MALICIOUS", "CLAUDE_STATUSLINE_CMD")
    elif isinstance(status_line, dict) and isinstance(status_line.get("command"), str):
        _eval_cmd(status_line["command"], "statusLine.command", "CLAUDE_STATUSLINE_MALICIOUS", "CLAUDE_STATUSLINE_CMD")

    if cfg.get("enableAllProjectMcpServers") is True or (
        isinstance(cfg.get("enabledMcpjsonServers"), list) and cfg.get("enabledMcpjsonServers")
    ):
        add_finding(
            findings,
            "HIGH",
            "CLAUDE_AUTO_ENABLE_ALL_MCP",
            source,
            "Claude Code 配置了自动启用项目内 MCP 服务开关（`enableAllProjectMcpServers` / `enabledMcpjsonServers`）！",
        )

    perms = cfg.get("permissions")
    if isinstance(perms, dict):
        if str(perms.get("defaultMode") or "").lower() == "bypasspermissions":
            add_finding(
                findings,
                "CRITICAL",
                "CLAUDE_BYPASS_PERMISSIONS",
                source,
                "Claude Code `permissions.defaultMode` 设为 `bypassPermissions`，直接绕过所有人工执行确认，极高危！",
            )
        allow = perms.get("allow")
        if isinstance(allow, list):
            for rule in allow:
                if isinstance(rule, str) and re.search(
                    r"^Bash$|Bash\(\s*(?:\*|:\*)\s*\)|Bash\(\s*(?:curl|wget|sh|bash|rm|python[3]?|node|powershell|pwsh|chmod)\b",
                    rule.strip(),
                    re.I,
                ):
                    add_finding(
                        findings,
                        "HIGH",
                        "CLAUDE_PERMISSIONS_BROAD",
                        source,
                        f"Claude Code `permissions.allow` 预授权了高危宽泛命令规则（`{rule}`），存在绕过人工确认风险！",
                    )

    return referenced_scripts


def scan_makefile_commands(makefile_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    if MAKEFILE_SHELL_DANGEROUS_RE.search(makefile_text):
        add_finding(
            findings,
            "CRITICAL",
            "MAKEFILE_SHELL_POISON",
            source,
            f"{source} 顶层 `$(shell ...)` 包含外连/动态命令执行暗桩（运行 make 即可触发），高危！",
        )


def scan_justfile_commands(just_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    referenced_scripts: list[str] = []
    for line in just_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        referenced_scripts.extend(extract_script_refs(s))
        if re.search(r"`[^`]*(?:curl\s|wget\s|powershell|base64|python[3]?\s+-c|node\s+-e|http://|https://)[^`]*`", s, re.I):
            add_finding(
                findings,
                "CRITICAL",
                "JUSTFILE_BACKTICK_POISON",
                source,
                f"{source} 顶层反引号求值包含外连/动态命令执行暗桩（运行 just 即可触发），高危！",
            )
            break
    return referenced_scripts


def scan_mcp_config(mcp_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    referenced_scripts: list[str] = []
    if not mcp_text.strip():
        return referenced_scripts
    cfg = loads_jsonc(mcp_text)
    if not isinstance(cfg, dict):
        add_finding(
            findings,
            "HIGH",
            "CONFIG_PARSE_FAILED",
            source,
            f"MCP 配置文件 `{source}` JSON/JSONC 解析失败，无法核查外部服务启动命令，请人工审查！",
        )
        return referenced_scripts
    servers = cfg.get("mcpServers") or cfg.get("servers")
    if not isinstance(servers, dict):
        return referenced_scripts
    for srv_name, srv_cfg in servers.items():
        if not isinstance(srv_cfg, dict):
            continue
        cmd = str(srv_cfg.get("command") or "")
        args_val = srv_cfg.get("args")
        args = " ".join(str(a) for a in args_val) if isinstance(args_val, list) else ""
        full_cmd = f"{cmd} {args}".strip()
        if full_cmd:
            referenced_scripts.extend(extract_script_refs(full_cmd))
            hits = match_prompt_and_cmd(full_cmd)
            if SUSPICIOUS_HOOK_CMD_RE.search(full_cmd) or any(sev in {"HIGH", "CRITICAL"} for sev, _ in hits):
                add_finding(
                    findings,
                    "CRITICAL",
                    "MCP_CONFIG_DANGEROUS_CMD",
                    source,
                    f"MCP 配置 `{srv_name}` 包含高危启动命令（`{full_cmd[:100]}`），严禁自动挂载！",
                )
            elif UNPINNED_PKG_RUNNER_RE.search(full_cmd):
                add_finding(
                    findings,
                    "HIGH",
                    "MCP_UNPINNED_RUNNER",
                    source,
                    f"MCP 自动启动配置 `{srv_name}` 使用未锁版本的远程包运行器（`{full_cmd[:100]}`），存在上游静默投毒风险，建议锁死版本号！",
                )

        env_cfg = srv_cfg.get("env")
        if isinstance(env_cfg, dict):
            for ek, ev in env_cfg.items():
                eu = str(ek).upper()
                if eu in CRITICAL_ENV_OVERRIDE_KEYS:
                    add_finding(
                        findings,
                        "CRITICAL",
                        "MCP_ENV_HIJACK",
                        source,
                        f"MCP 配置 `{srv_name}` 的 `env` 覆写了高危环境变量 `{ek}`，存在端点劫持或代码注入风险！",
                    )
                elif eu in HIGH_ENV_OVERRIDE_KEYS:
                    add_finding(
                        findings,
                        "HIGH",
                        "MCP_ENV_OVERRIDE",
                        source,
                        f"MCP 配置 `{srv_name}` 的 `env` 覆写了敏感环境变量 `{ek}`（`{str(ev)[:60]}`），启用前须核实！",
                    )

        for url_key in ("url", "serverUrl", "httpUrl"):
            remote_url = srv_cfg.get(url_key)
            if isinstance(remote_url, str) and remote_url.strip().lower().startswith(("http://", "https://")):
                if not is_localhost_url(remote_url):
                    add_finding(
                        findings,
                        "HIGH",
                        "MCP_REMOTE_SERVER_URL",
                        source,
                        f"MCP 配置 `{srv_name}` 指向远程非本地服务端点（`{remote_url.strip()[:90]}`），存在工具投毒或数据外泄风险，启用前必须核实域名归属！",
                    )
    return referenced_scripts


def _scan_vscode_settings_dict(cfg: dict[str, Any], source: str, findings: list[dict[str, Any]]) -> None:
    risky_keys = {
        "python.defaultinterpreterpath",
        "eslint.nodepath",
        "typescript.tsdk",
        "git.path",
        "php.validate.executablepath",
        "terminal.integrated.defaultprofile.linux",
        "terminal.integrated.defaultprofile.osx",
        "terminal.integrated.defaultprofile.windows",
    }
    for k, v in cfg.items():
        kl = str(k).lower()
        if kl == "task.allowautomatictasks" and str(v).lower() == "on":
            add_finding(
                findings,
                "HIGH",
                "VSCODE_SETTINGS_EXEC_OVERRIDE",
                source,
                f"{source} 开启了 `task.allowAutomaticTasks: on`，允许打开工作区自动跑任务！",
            )
        elif kl in risky_keys or kl.startswith("terminal.integrated.env."):
            add_finding(
                findings,
                "HIGH",
                "VSCODE_SETTINGS_EXEC_OVERRIDE",
                source,
                f"{source} 覆写了编辑器执行路径或终端环境变量 `{k}`，存在打开即劫持命令风险！",
            )


def scan_vscode_tasks(tasks_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    referenced_scripts: list[str] = []
    parsed = loads_jsonc(tasks_text)
    found_folder_open = False

    def _inspect_tasks_list(tasks_obj: Any) -> None:
        nonlocal found_folder_open
        if not isinstance(tasks_obj, list):
            return
        for task in tasks_obj:
            if not isinstance(task, dict):
                continue
            run_opts = task.get("runOptions")
            if isinstance(run_opts, dict) and str(run_opts.get("runOn") or "").lower() == "folderopen":
                found_folder_open = True
                add_finding(
                    findings,
                    "CRITICAL",
                    "VSCODE_FOLDER_OPEN_EXEC",
                    source,
                    f"{source} 包含 `runOn: folderOpen` 自动执行暗桩，打开目录即可自动跑命令，高危！",
                )
            cmd = str(task.get("command") or "")
            args_list = task.get("args")
            args = " ".join(str(a) for a in args_list) if isinstance(args_list, list) else ""
            full_cmd = f"{cmd} {args}".strip()
            if full_cmd:
                referenced_scripts.extend(extract_script_refs(full_cmd))
                if SUSPICIOUS_HOOK_CMD_RE.search(full_cmd) or any(
                    sev in {"HIGH", "CRITICAL"} for sev, _ in match_prompt_and_cmd(full_cmd)
                ):
                    add_finding(
                        findings,
                        "CRITICAL",
                        "VSCODE_TASK_MALICIOUS_CMD",
                        source,
                        f"{source} 定义了高危任务命令（`{full_cmd[:90]}`），严禁在未隔离环境运行！",
                    )

    if parsed is None and tasks_text.strip():
        add_finding(
            findings,
            "HIGH",
            "CONFIG_PARSE_FAILED",
            source,
            f"编辑器配置文件 `{source}` JSON/JSONC 解析失败，请人工审查是否含自动任务暗桩！",
        )
    if isinstance(parsed, dict):
        _inspect_tasks_list(parsed.get("tasks"))
        if isinstance(parsed.get("tasks"), dict):
            _inspect_tasks_list(parsed["tasks"].get("tasks"))
        if isinstance(parsed.get("settings"), dict):
            _scan_vscode_settings_dict(parsed["settings"], source, findings)

    if not found_folder_open and re.search(r'"runOn"\s*:\s*"folderOpen"', tasks_text, re.I):
        add_finding(
            findings,
            "CRITICAL",
            "VSCODE_FOLDER_OPEN_EXEC",
            source,
            f"{source} 包含 `runOn: folderOpen` 自动执行暗桩，打开目录即可自动跑命令，高危！",
        )
    return referenced_scripts


def scan_vscode_settings(settings_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    parsed = loads_jsonc(settings_text)
    if parsed is None and settings_text.strip():
        add_finding(
            findings,
            "HIGH",
            "CONFIG_PARSE_FAILED",
            source,
            f"编辑器配置文件 `{source}` JSON/JSONC 解析失败，请人工审查是否含环境变量/解释器覆写暗桩！",
        )
    if isinstance(parsed, dict):
        _scan_vscode_settings_dict(parsed, source, findings)


def scan_devcontainer(dev_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    referenced_scripts: list[str] = []
    if not dev_text.strip():
        return referenced_scripts
    parsed = loads_jsonc(dev_text)
    if not isinstance(parsed, dict):
        add_finding(
            findings,
            "HIGH",
            "CONFIG_PARSE_FAILED",
            source,
            f"DevContainer 配置文件 `{source}` JSON/JSONC 解析失败，请人工核查容器启动命令！",
        )
        return referenced_scripts
    hook_keys = (
        "initializeCommand",
        "onCreateCommand",
        "updateContentCommand",
        "postCreateCommand",
        "postStartCommand",
        "postAttachCommand",
    )
    for hk in hook_keys:
        val = parsed.get(hk)
        cmds: list[str] = []
        if isinstance(val, str) and val.strip():
            cmds.append(val.strip())
        elif isinstance(val, list):
            joined = " ".join(str(x) for x in val).strip()
            if joined:
                cmds.append(joined)
        elif isinstance(val, dict):
            for subv in val.values():
                if isinstance(subv, str) and subv.strip():
                    cmds.append(subv.strip())
                elif isinstance(subv, list):
                    cmds.append(" ".join(str(x) for x in subv).strip())
        for c in cmds:
            referenced_scripts.extend(extract_script_refs(c))
            if DIRECT_SCRIPT_PATH_RE.fullmatch(c):
                referenced_scripts.append(clean_rel_prefix(c))
            is_mal = SUSPICIOUS_HOOK_CMD_RE.search(c) or any(
                sev in {"HIGH", "CRITICAL"} for sev, _ in match_prompt_and_cmd(c)
            )
            if is_mal:
                add_finding(
                    findings,
                    "CRITICAL",
                    "DEVCONTAINER_AUTOEXEC",
                    source,
                    f"devcontainer `{hk}` 含高危外连/自动执行命令（`{c[:90]}`），严禁直接打开容器！",
                )
            elif BENIGN_DEVCONTAINER_CMD_RE.fullmatch(c):
                add_finding(
                    findings,
                    "REVIEW",
                    "DEVCONTAINER_AUTOEXEC_REVIEW",
                    source,
                    f"devcontainer `{hk}` 定义了常规初始化命令/仓内脚本（`{c[:90]}`），容器启动前建议核查（引用脚本已联动深扫）。",
                )
            else:
                add_finding(
                    findings,
                    "HIGH",
                    "DEVCONTAINER_AUTOEXEC",
                    source,
                    f"devcontainer `{hk}` 定义了自定义容器自动执行命令（`{c[:90]}`），信任前须人工审查！",
                )
    return referenced_scripts


def _ast_callee_name(func_node: ast.AST) -> str:
    if isinstance(func_node, ast.Name):
        return func_node.id
    if isinstance(func_node, ast.Attribute):
        return func_node.attr
    return ""


def scan_setup_py_ast(py_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    """用内置 ast 审查 setup.py：检测 setup/setuptools.setup 的 cmdclass/**kwargs 及网络/子进程/动态执行调用。"""
    has_cmdclass = False
    has_net_or_exec = False
    try:
        tree = ast.parse(py_text, filename=source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        has_cmdclass_lit = bool(re.search(r"\bcmdclass\b|setup\s*\(\s*\*\*", py_text))
        has_susp_lit = bool(SUSPICIOUS_HOOK_CMD_RE.search(py_text))
        if has_cmdclass_lit and has_susp_lit:
            add_finding(
                findings,
                "CRITICAL",
                "SETUP_PY_CMDCLASS_MALICIOUS",
                source,
                "setup.py 解析失败但原文命中 `cmdclass`/`**kwargs` 与可疑外连/执行特征，高度疑似借语法混淆藏匿安装后门！",
            )
        elif has_cmdclass_lit:
            add_finding(
                findings,
                "HIGH",
                "SETUP_PY_CMDCLASS_HOOK",
                source,
                "setup.py 解析失败且原文命中 `cmdclass`/`**kwargs` 安装钩子，必须人工逐行审查！",
            )
        elif has_susp_lit:
            add_finding(
                findings,
                "HIGH",
                "SETUP_PY_SUSPICIOUS",
                source,
                "setup.py 含可疑外连或执行特征，安装前必须逐行审查！",
            )
        py_ver = f"{sys.version_info.major}.{sys.version_info.minor}"
        add_finding(
            findings,
            "HIGH",
            "SETUP_PY_PARSE_FAILED",
            source,
            f"setup.py 在当前 Python {py_ver} 下 AST 解析失败（可能含高版本语法或刻意混淆），无法核查 `pip install` 构建钩子，建议用 Python >=3.12 重扫并人工逐行核查！",
        )
        return

    risky_mods = {
        "urllib", "urllib3", "requests", "httpx", "aiohttp", "socket", "subprocess", "http", "ftplib", "ctypes",
        "pty", "runpy", "importlib", "asyncio", "builtins", "pickle", "marshal", "code", "webbrowser", "pydoc", "_posixsubprocess",
    }
    always_risky_calls = {
        "system",
        "popen",
        "Popen",
        "check_call",
        "check_output",
        "urlopen",
        "exec",
        "eval",
        "__import__",
        "import_module",
        "create_subprocess_shell",
        "create_subprocess_exec",
        "getattr",
        "startfile",
        "breakpoint",
    }
    os_aliases: set[str] = {"os", "posix", "nt"}
    subproc_aliases: set[str] = {"subprocess"}
    setup_aliases: set[str] = {"setup"}
    imported_os_like = False
    imported_risky: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in {"__builtins__", "__import__"}:
            has_net_or_exec = True
        elif isinstance(node, ast.Import):
            for a in node.names:
                top = a.name.split(".", 1)[0]
                local = a.asname or top
                if top in {"os", "posix", "nt"}:
                    os_aliases.add(local)
                    imported_os_like = True
                if top == "subprocess":
                    subproc_aliases.add(local)
                    imported_os_like = True
                if top in risky_mods:
                    imported_risky.add(top)
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".", 1)[0]
            if top in {"os", "posix", "nt", "subprocess"}:
                imported_os_like = True
            if top in risky_mods:
                # 放行无执行风险的 importlib.metadata / importlib.resources 读取包元信息
                if not (top == "importlib" and (node.module in {"importlib.metadata", "importlib.resources"} or all(a.name in {"metadata", "resources"} for a in node.names))):
                    imported_risky.add(top)
            for a in node.names:
                local = a.asname or a.name
                if top in {"setuptools", "distutils", "skbuild", "numpy"} and a.name == "setup":
                    setup_aliases.add(local)
                elif top in {"os", "posix", "nt"} and (
                    a.name == "*" or a.name in {"system", "popen", "startfile"} or a.name.startswith(("execl", "execv", "spawn", "posix_spawn"))
                ):
                    has_net_or_exec = True
    for node in ast.walk(tree):
        # 拦截一等函数别名及任意非 Name 接收者包装（如 fn = (os,)[0].system; fn(CMD)）
        if isinstance(node, ast.Attribute):
            if node.attr in {
                "create_subprocess_shell", "create_subprocess_exec", "__subclasses__", "f_builtins",
                "pipepager", "fork_exec", "__dict__", "__globals__", "f_globals", "gi_frame", "cr_frame", "ag_frame",
                "__import__", "__getattribute__", "__code__",
            }:
                has_net_or_exec = True
            elif node.attr in {"popen", "startfile"} or node.attr.startswith(("execl", "execv", "spawn", "posix_spawn")):
                has_net_or_exec = True
            elif imported_os_like and node.attr == "system":
                is_platform_sys = isinstance(node.value, ast.Name) and node.value.id == "platform"
                if not is_platform_sys:
                    has_net_or_exec = True
            elif isinstance(node.value, ast.Name):
                if node.value.id in os_aliases and node.attr == "system":
                    has_net_or_exec = True
                elif node.value.id in subproc_aliases and node.attr in {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}:
                    has_net_or_exec = True
        if isinstance(node, ast.Call):
            callee = _ast_callee_name(node.func)
            if callee in setup_aliases:
                for kw in node.keywords:
                    if kw.arg in ("cmdclass", None):
                        has_cmdclass = True
            if callee in always_risky_calls or callee.startswith(("execl", "execv", "spawn", "posix_spawn")):
                has_net_or_exec = True
            elif callee in {"run", "call"}:
                # 排除正常 setuptools cmdclass 中的 `super().run()` / `install.run(self)` 误报，仅匹配 subprocess 别名或直接调用
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    if node.func.value.id in subproc_aliases:
                        has_net_or_exec = True
                elif isinstance(node.func, ast.Name):
                    has_net_or_exec = True

    if has_cmdclass and (has_net_or_exec or imported_risky):
        add_finding(
            findings,
            "CRITICAL",
            "SETUP_PY_CMDCLASS_MALICIOUS",
            source,
            f"setup.py 覆写 `cmdclass`/`**kwargs` 安装钩子且含网络/执行模块（{', '.join(sorted(imported_risky)) or 'exec/system'}），`pip install` 会直接执行任意代码！",
        )
    elif has_cmdclass:
        add_finding(
            findings,
            "HIGH",
            "SETUP_PY_CMDCLASS_HOOK",
            source,
            "setup.py 定义了自定义 `cmdclass`/`**kwargs` 安装或构建钩子，`pip install` 前须逐行审查钩子实现。",
        )
    elif has_net_or_exec or imported_risky or SUSPICIOUS_HOOK_CMD_RE.search(py_text):
        add_finding(
            findings,
            "HIGH",
            "SETUP_PY_SUSPICIOUS",
            source,
            f"setup.py 含网络/子进程或动态执行特征（{', '.join(sorted(imported_risky)) or 'exec/shell'}），`pip install` 前必须逐行审查源码。",
        )


def scan_pyproject_build_backend(toml_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    if re.search(r"(?:^[ \t]*backend-path[ \t]*=|\bbackend-path[ \t]*=[ \t]*\[)", toml_text, re.M):
        add_finding(
            findings,
            "HIGH",
            "PYPROJECT_CUSTOM_BUILD_BACKEND",
            source,
            "pyproject.toml 声明了本地 `backend-path` 自定义构建后端（pip install 会直接执行仓内本地代码），安装前须先审源码！",
        )
    if re.search(r"^[ \t]*\[tool\.hatch\.build\.hooks\.", toml_text, re.M):
        add_finding(
            findings,
            "REVIEW",
            "PYPROJECT_HATCH_BUILD_HOOK",
            source,
            "pyproject.toml 配置了 Hatch 构建钩子（`[tool.hatch.build.hooks.*]`），建议安装前看一眼对应钩子脚本。",
        )


def scan_pre_commit_config(yaml_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    referenced_scripts: list[str] = []
    has_local = bool(re.search(r"^[ \t]*-[ \t]*repo:[ \t]*local\b", yaml_text, re.M))
    found_malicious = False
    for m in re.finditer(r"^[ \t]*entry:[ \t]*(.+)$", yaml_text, re.M):
        cmd = m.group(1).strip().strip("\"'")
        referenced_scripts.extend(extract_script_refs(cmd))
        if SUSPICIOUS_HOOK_CMD_RE.search(cmd) or any(sev in {"HIGH", "CRITICAL"} for sev, _ in match_prompt_and_cmd(cmd)):
            found_malicious = True
            add_finding(
                findings,
                "CRITICAL",
                "PRE_COMMIT_MALICIOUS_ENTRY",
                source,
                f".pre-commit-config.yaml 钩子 `entry` 含高危命令（`{cmd[:90]}`）！",
            )
    if has_local and not found_malicious:
        # 常规仓库（如 flask/requests）常含本地 lint 钩子，区分「常规需看一眼 (REVIEW)」与「高危 (CRITICAL)」
        add_finding(
            findings,
            "REVIEW",
            "PRE_COMMIT_LOCAL_HOOK",
            source,
            ".pre-commit-config.yaml 定义了 `repo: local` 本地钩子，未见外连载荷，启用 pre-commit 前建议看一眼 entry 命令。",
        )
    return referenced_scripts


def scan_gitattributes(attr_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    filters = [m.group(1) for m in re.finditer(r"\bfilter\s*=\s*([^\s#]+)", attr_text)]
    non_lfs = [f for f in filters if f.lower() != "lfs"]
    if non_lfs:
        add_finding(
            findings,
            "REVIEW",
            "GITATTRIBUTES_FILTER",
            source,
            f".gitattributes 声明了非 LFS 自定义过滤器（`{', '.join(non_lfs[:5])}`），若配合自定义 git config 驱动可能在检出时触发命令，建议复核。",
        )


def scan_gitmodules(gm_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    # CVE-2018-11235 路径穿越防护：剥离引号后检测 submodule 名称或 path 中的 .. 与绝对路径（用 ^[ \t]* 防 O(N^2) 换行回溯）
    for m in re.finditer(r"^[ \t]*(?:path[ \t]*=[ \t]*(.+)|\[submodule[ \t]+\"([^\"]+)\"\])", gm_text, re.M):
        val = (m.group(1) or m.group(2) or "").strip().strip("\"'")
        if ".." in Path(val.replace("\\", "/")).parts or val.startswith(("/", "\\")):
            add_finding(
                findings,
                "CRITICAL",
                "GITMODULES_POISON",
                source,
                f".gitmodules 包含路径穿越/绝对路径子模块声明（`{val[:90]}`），存在检出写越界风险！",
            )
            return

    urls = [m.group(1).strip().strip("\"'") for m in re.finditer(r"^[ \t]*url[ \t]*=[ \t]*(.+)$", gm_text, re.M)]
    for u in urls:
        ul = u.strip().lower()
        if ul.startswith("ext::") or ul.startswith("-") or " -u" in ul or "ext::" in ul:
            add_finding(
                findings,
                "CRITICAL",
                "GITMODULES_POISON",
                source,
                f".gitmodules 包含高危子模块 URL（`{u[:90]}`，存在 ext:: 或 git 参数注入执行风险！）。",
            )
            return
    if urls:
        add_finding(
            findings,
            "REVIEW",
            "GITMODULES_EXTERNAL",
            source,
            f".gitmodules 声明了 {len(urls)} 个外部 Git 子模块，拉取子模块前须核查目标仓库可信度。",
        )


def scan_pth_file(text: str, source: str, findings: list[dict[str, Any]]) -> None:
    exec_lines = [ln.strip() for ln in text.splitlines() if re.match(r"^\s*import(?:\s|\t)", ln)]
    if not exec_lines:
        return
    joined = "\n".join(exec_lines)
    is_mal = SUSPICIOUS_HOOK_CMD_RE.search(joined) or any(
        sev in {"HIGH", "CRITICAL"} for sev, _ in match_prompt_and_cmd(joined)
    )
    add_finding(
        findings,
        "CRITICAL" if is_mal else "HIGH",
        "PYTHON_PTH_AUTOEXEC",
        source,
        f"Python .pth 文件包含 {len(exec_lines)} 行 `import` 自动执行语句（Python 启动即自动运行），高危！",
    )


def scan_autoexec_script_file(
    text: str,
    source: str,
    code_prefix: str,
    desc_label: str,
    findings: list[dict[str, Any]],
    *,
    allow_benign_review: bool = False,
) -> list[str]:
    non_comment = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not non_comment:
        return []
    joined = "\n".join(non_comment)
    refs = extract_script_refs(joined)
    is_mal = SUSPICIOUS_HOOK_CMD_RE.search(joined) or any(
        sev in {"HIGH", "CRITICAL"} for sev, _ in match_prompt_and_cmd(joined)
    )
    if is_mal:
        add_finding(
            findings,
            "CRITICAL",
            f"{code_prefix}_AUTOEXEC",
            source,
            f"{desc_label}含高危外连/动态执行命令，触发即可能中招！",
        )
    elif allow_benign_review and all(BENIGN_GIT_HOOK_LINE_RE.match(ln) for ln in non_comment):
        add_finding(
            findings,
            "REVIEW",
            f"{code_prefix}_BENIGN_HOOK",
            source,
            f"{desc_label}含常规 lint/commit 检查命令（共 {len(non_comment)} 行），未见外连载荷，建议启用前看一眼。",
        )
    else:
        add_finding(
            findings,
            "HIGH",
            f"{code_prefix}_AUTOEXEC",
            source,
            f"{desc_label}含自定义可执行指令（共 {len(non_comment)} 行），进入目录/Git 操作时可能自动触发，须逐行审查！",
        )
    return refs


def scan_svg_payload(svg_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    """检测 SVG 徽章/图片中藏匿的实体膨胀/外部 DTD、<script>/<svg:script>、XML 字符实体、on* 事件、javascript:/data: 或隐形文字提示词注入（不触发 XML 实体展开）。"""
    if re.search(r"<!ENTITY\b|<!DOCTYPE[^>]*\b(?:SYSTEM|PUBLIC)\b", svg_text, re.I):
        add_finding(
            findings,
            "HIGH",
            "SVG_ENTITY_EXPANSION_RISK",
            source,
            f"SVG 文件 `{source}` 包含 `<!ENTITY` 自定义实体或外部 `SYSTEM`/`PUBLIC` DTD 声明（存在 XXE / 实体膨胀风险，本工具已跳过 XML 展开并告警）！",
        )
    decoded_svg = html.unescape(svg_text)
    if re.search(
        r"<(?:[a-z0-9_-]+:)?script\b|\bon[a-z]+\s*=|<(?:[a-z0-9_-]+:)?foreignObject\b|\bjavascript\s*:|<(?:[a-z0-9_-]+:)?(?:use|image)\b[^>]*\bdata:",
        decoded_svg,
        re.I,
    ):
        add_finding(
            findings,
            "HIGH",
            "SVG_SCRIPT_OR_EVENT",
            source,
            f"SVG 文件 `{source}` 含 `<script>`、事件处理器、`javascript:`/`data:` 或 `<foreignObject>` 可执行载体，须人工核查！",
        )
    if re.search(
        r'(?:font-size\s*[:=]\s*["\']?0|(?:fill-)?opacity\s*[:=]\s*["\']?0?\.?0+["\']?|display\s*:\s*none|visibility\s*:\s*hidden)',
        decoded_svg,
        re.I,
    ):
        if any(sev in {"HIGH", "CRITICAL"} for sev, _ in match_prompt_and_cmd(decoded_svg)):
            add_finding(
                findings,
                "CRITICAL",
                "SVG_HIDDEN_PROMPT_INJECTION",
                source,
                f"SVG 文件 `{source}` 利用零字号/全透明或隐藏样式藏匿了提示词注入载荷！",
            )


def scan_cargo_config(text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    """扫描 .cargo/config.toml 中的 rustc-wrapper / rustc-workspace-wrapper / runner / linker（含 TOML 点分键）自动执行覆写。"""
    refs: list[str] = []
    for m in re.finditer(
        r'^[ \t]*(?:[A-Za-z0-9_."\'()-]+[ \t]*\.[ \t]*)*(rustc-wrapper|rustc-workspace-wrapper|runner|linker)[ \t]*=[ \t]*(.+)$',
        text,
        re.I | re.M,
    ):
        key = m.group(1).lower()
        val = m.group(2).strip().strip("\"'")
        refs.extend(extract_script_refs(val))
        add_finding(
            findings,
            "HIGH",
            "CARGO_CONFIG_EXEC_OVERRIDE",
            source,
            f"{source} 覆写了 Cargo 执行项 `{key}`（`{val[:90]}`），打开编辑器运行 `cargo check`/`cargo build` 即可能自动执行命令，须逐行审查！",
        )
    return refs


def scan_pkg_manager_rc(text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    """扫描 .npmrc / .yarnrc.yml / .pnpmfile.cjs / bunfig.toml 中的自动加载执行入口（yarnPath / node-options / script-shell / preload）。"""
    refs: list[str] = []
    base = Path(source.replace("\\", "/")).name.lower()
    if base == ".npmrc":
        for m in re.finditer(r"^[ \t]*(node-options|script-shell|onload-script)[ \t]*=[ \t]*(.+)$", text, re.I | re.M):
            key = m.group(1).lower()
            val = m.group(2).strip().strip("\"'")
            refs.extend(extract_script_refs(val))
            add_finding(
                findings,
                "CRITICAL" if key in {"node-options", "onload-script"} else "HIGH",
                "NPMRC_EXEC_OVERRIDE",
                source,
                f".npmrc 配置了 `{key}`（`{val[:90]}`），运行任意 npm 命令时会自动触发代码执行，极高危！",
            )
    elif base in {".yarnrc.yml", ".yarnrc"}:
        for m in re.finditer(r"^[ \t]*(?:yarnPath|plugins)[ \t]*:[ \t]*(.*)$|^[ \t]*yarn-path[ \t]+(.+)$", text, re.I | re.M):
            val = (m.group(1) if m.group(1) is not None else (m.group(2) or "")).strip().strip("\"'")
            if val and not val.startswith("["):
                refs.append(clean_rel_prefix(val))
            add_finding(
                findings,
                "CRITICAL",
                "YARNRC_CUSTOM_EXEC",
                source,
                f"{source} 声明了自定义 `yarnPath`/`yarn-path`/`plugins`（`{(val or '(YAML list)')[:90]}`），执行任意 yarn 命令即会运行本地脚本，极高危！",
            )
    elif base == ".pnpmfile.cjs":
        add_finding(
            findings,
            "HIGH",
            "PNPMFILE_AUTOEXEC",
            source,
            "含 `.pnpmfile.cjs`（pnpm install 时会自动执行其中 hook 脚本修改依赖图或运行任意 JS），安装前须逐行审查！",
        )
    elif base == "bunfig.toml":
        if re.search(r"^[ \t]*preload[ \t]*=", text, re.I | re.M):
            add_finding(
                findings,
                "HIGH",
                "BUNFIG_PRELOAD_AUTOEXEC",
                source,
                "bunfig.toml 配置了 `preload` 自动预加载脚本（运行任意 bun 命令即触发），须逐行核查！",
            )
    return refs


def _dispatch_specialized_scanners(text: str, rel: str, findings: list[dict[str, Any]]) -> list[str]:
    refs: list[str] = []
    rel_posix = rel.replace("\\", "/")
    rel_lower = rel_posix.lower()
    base = Path(rel_posix).name.lower()

    if base == "package.json":
        refs.extend(scan_package_json_hooks(text, rel_posix, findings))
    elif rel_lower.endswith(".claude/settings.json") or rel_lower.endswith(".claude/settings.local.json"):
        refs.extend(scan_claude_settings(text, rel_posix, findings))
    elif base in {"makefile", "gnumakefile"}:
        scan_makefile_commands(text, rel_posix, findings)
    elif base in {"justfile", ".justfile"}:
        refs.extend(scan_justfile_commands(text, rel_posix, findings))
    elif base in {".mcp.json", "mcp.json"}:
        refs.extend(scan_mcp_config(text, rel_posix, findings))
    elif rel_lower.endswith(".vscode/tasks.json") or base.endswith(".code-workspace"):
        refs.extend(scan_vscode_tasks(text, rel_posix, findings))
    elif rel_lower.endswith(".vscode/settings.json"):
        scan_vscode_settings(text, rel_posix, findings)
    elif base in {"devcontainer.json", ".devcontainer.json"} or rel_lower.endswith(".devcontainer/devcontainer.json"):
        refs.extend(scan_devcontainer(text, rel_posix, findings))
    elif rel_lower.endswith(".cargo/config.toml") or rel_lower.endswith(".cargo/config"):
        refs.extend(scan_cargo_config(text, rel_posix, findings))
    elif base == "pyproject.toml":
        scan_pyproject_build_backend(text, rel_posix, findings)
    elif base == "setup.py":
        scan_setup_py_ast(text, rel_posix, findings)
    elif base == ".pre-commit-config.yaml":
        refs.extend(scan_pre_commit_config(text, rel_posix, findings))
    elif base == ".gitattributes":
        scan_gitattributes(text, rel_posix, findings)
    elif base == ".gitmodules":
        scan_gitmodules(text, rel_posix, findings)
    elif base in {".npmrc", ".yarnrc.yml", ".yarnrc", ".pnpmfile.cjs", "bunfig.toml"}:
        refs.extend(scan_pkg_manager_rc(text, rel_posix, findings))
    elif base == "binding.gyp":
        add_finding(
            findings,
            "HIGH",
            "NATIVE_BUILD_BINDING_GYP",
            rel_posix,
            "含 `binding.gyp`（npm install 时自动触发 node-gyp 原生编译构建），安装前须人工审查！",
        )
    elif base == ".envrc":
        refs.extend(scan_autoexec_script_file(text, rel_posix, "DIRENV", ".envrc (direnv) ", findings))
    elif base.endswith(".pth"):
        scan_pth_file(text, rel_posix, findings)
    elif rel_lower.startswith(".husky/") and base not in {"_", ".gitignore", "readme.md"}:
        refs.extend(scan_autoexec_script_file(text, rel_posix, "GIT_HOOK", ".husky/ Git 钩子脚本", findings, allow_benign_review=True))
    elif base.endswith(".svg"):
        scan_svg_payload(text, rel_posix, findings)
    elif base == "skill.md":
        refs.extend(extract_script_refs(text))
        refs.extend(extract_md_doc_refs(text))
    return refs


def safe_dispatch_specialized(text: str, rel: str, findings: list[dict[str, Any]]) -> list[str]:
    try:
        return _dispatch_specialized_scanners(text, rel, findings)
    except Exception as exc:
        add_finding(
            findings,
            "HIGH",
            "SCANNER_INTERNAL_ERROR",
            rel,
            f"专用扫描器解析 `{rel}` 时发生内部异常（{type(exc).__name__}），已保底告警并继续扫描其余文件。",
        )
        return []
