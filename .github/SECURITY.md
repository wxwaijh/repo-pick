# Security Policy（安全漏洞上报说明）

## 支持版本

| 版本 | 安全维护状态 |
| :--- | :---: |
| `v2.1.x`（最新 Release） | ✅ 活跃维护 |
| `< v2.1.0` | ❌ 请升级至最新版本 |

## 如何私密上报安全漏洞（请勿直接发公开 Issue）

如果你在 `repo-pick` 或 `repo-shield` 自身发现了以下**真实安全问题**：
- 动态随机 Nonce 围栏或不可信文本脱毒（`pick_guard.py` / `safety_rules.py`）被绕过导致高危提示词注入逃逸；
- 本地软链/路径解析越界访问宿主机敏感文件、触发 Windows SMB/UNC 凭据外泄或 ReDoS 拒绝服务；
- 构建打包（`validate_skill.py` / `build_workbuddy_zips.py` / `generate_sbom.py`）或 GitHub Actions 发布流水线存在供应链风险；

请优先通过本仓库的 **GitHub Private Vulnerability Reporting** 私密上报：
👉 `https://github.com/wxwaijh/repo-pick/security/advisories/new`

我们会在收到上报后尽快复现、补充离线回归测试与对抗样本（`tools/run_security_eval.py`），并在修复发版说明中致谢。

## 已知静态边界（非漏洞范围）

`repo-shield` 明确设计并声明为**纯标准库零依赖的首道静态快筛轻盾**，以下已知静态分析天然边界已在文档中公开声明（不属于工具自身安全漏洞，欢迎作为 `enhancement` 探讨启发式改进）：
1. 跨多文件动态拼接、重度运行时反射、加密载荷或编译后二进制文件；
2. 利用正规业务 SDK 向自定义域名外传数据的纯语义后门（仍须配合专业 AST/污点引擎如 `SkillSpector` / `agent-audit` 及人工入口源码审查）。
