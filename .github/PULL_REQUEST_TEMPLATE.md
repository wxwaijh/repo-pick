## 变更摘要
- 涉及模块：（`skills/repo-pick` / `skills/repo-shield` / `tools/` / 文档）
- 解决的问题或关联 Issue：

## 架构与安全红线自检清单（提交前必勾）
- [ ] **零第三方依赖**：`skills/repo-pick/scripts/` 与 `skills/repo-shield/scripts/` 仅使用 Python `3.10–3.13` 标准库（符合 `tools/generate_sbom.py` 中 `ALLOWED_RUNTIME_STDLIB_MODS` 最小安全白名单），未使用 Python 3.11+ 专属模块（如 `tomllib`）或运行时 `subprocess`。
- [ ] **双包严格自包含**：未在任一 `SKILL.md` 或交付模板中引用另一技能包或不存在的 `.py` 文件名。
- [ ] **离线确定性回归用例**：已在 `tests/test_repo_pick.py` 或 `tools/run_security_eval.py` 补充不连外网的离线回归测试（先复现失败，再修复变绿）。
- [ ] **诚实边界与防注入自保**：外部不可信文本已通过 `pick_guard` / `safety_rules` 脱毒并置于动态随机 Nonce 围栏内；解析失败诚实返回 `UNKNOWN` / `HIGH`，绝不静默放行。
- [ ] **本地全量门禁通过**（`python -B` 零字节码污染）：
  - `python -B -m unittest discover -s tests -v`
  - `python -B tools/run_security_eval.py`
  - `python -B tools/build_workbuddy_zips.py --out-dir dist`
  - `python -B tools/validate_skill.py skills/repo-pick --zip dist/repo-pick-workbuddy.zip`
  - `python -B tools/validate_skill.py skills/repo-shield --zip dist/repo-shield-workbuddy.zip`
  - `python -B tools/generate_sbom.py --zip dist/repo-pick-workbuddy.zip --skill-dir skills/repo-pick --out dist/repo-pick.cdx.json`
  - `python -B tools/generate_sbom.py --zip dist/repo-shield-workbuddy.zip --skill-dir skills/repo-shield --out dist/repo-shield.cdx.json`
  - `python -B skills/repo-shield/scripts/repo_safety.py skills/repo-pick --strict`
  - `python -B skills/repo-shield/scripts/repo_safety.py skills/repo-shield --strict`
