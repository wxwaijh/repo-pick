<p align="center">
  <img src="assets/icon-repo-pick.png" width="120" alt="Repo Pick Icon" />
</p>

<h1 align="center">Repo Pick · GitHub找现成工具 (v2.1.0)</h1>

<p align="center">
  <strong>Stop letting AI build everything from scratch! Search GitHub for ready-made open-source tools first — compare candidates side by side, extract real public APIs straight from source, and map the exact minimal list of files and lines needed to lift out just the feature you want.</strong>
</p>

<p align="center">
  <a href="https://github.com/wxwaijh/repo-pick/actions/workflows/ci.yml"><img src="https://github.com/wxwaijh/repo-pick/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%E2%80%933.13%20Stdlib%20Only-green.svg" alt="Python 3.10-3.13 Stdlib Only" />
  <img src="https://img.shields.io/badge/Zero%20Dependencies-No%20Token%20Required-brightgreen.svg" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/Suite-repo--pick%20%2B%20repo--shield-orange.svg" alt="Repo Pick + Repo Shield" />
</p>

<p align="center">
  <a href="README.md">简体中文 README</a> ·
  <a href="#why-repo-pick">Why Repo Pick</a> ·
  <a href="#see-it-in-30-seconds-search--compare--verify-apis--extract">30s Demo</a> ·
  <a href="#companion-security-gate-repo-shield">Repo Shield</a> ·
  <a href="#quick-install">Quick Install</a> ·
  <a href="#verification--supply-chain">Verification</a>
</p>

---

## Why `Repo Pick`?

| Without `Repo Pick` | With `Repo Pick` |
| :--- | :--- |
| AI reinvents a 1,000-line half-baked wheel from scratch (or hallucinates repo names) | **Search first (`search`)**: relevance-sorted multi-query GitHub discovery that protects mature `≥500⭐` classics while keeping niche gems |
| Pulling in a "tiny" library quietly drags in heavy dependencies or a 6,000-line monolith | **Side-by-side `compare`**: ranks 2–4 peer candidates by license, runtime deps, and minimal extractable code size |
| Trusting marketing READMEs only to discover tangled internals or mismatched APIs | **Real source APIs + exact copy list (`extract`)**: in **~3 REST calls** (no token required), lists real exported classes/functions and the exact files + lines needed to extract a module |
| Blindly cloning untrusted repos with hidden install hooks or prompt injections | **Companion `Repo Shield` gate**: pins exact 40-char Commit SHAs and hands off to standalone [`repo-shield`](skills/repo-shield/SKILL.md) before cloning or copying |

> **CLI Output Language Note**: Markdown reports from the CLI currently render in Simplified Chinese; pass `--format json` for language-neutral structured data in automated pipelines.

---

## See It in 30 Seconds: Search → Compare → Verify APIs → Extract

Pure Python 3 stdlib — zero `pip install`, zero third-party packages, zero runtime `subprocess`, runs token-free:

### 1. Compare Peer Libraries Side by Side (`compare`)

Classic JavaScript date-library showdown: `iamkun/dayjs` vs `moment/moment`:

```bash
python skills/repo-pick/scripts/scout_github.py compare iamkun/dayjs moment/moment
```

Real run summary (~3 REST calls per repo + `raw.githubusercontent.com` static fetches that do not consume GitHub REST API quota; note `raw.githubusercontent.com` has its own rate limits):

```text
Lightest extractable candidate: iamkun/dayjs (4 files / 564 lines / 0 external deps)

| Repo (Pinned SHA)            | Lang / Stars        | License  | Size / Root Deps | Minimal Extractable Closure                 | Guard / Clues         |
| iamkun/dayjs (86949ca09f12)  | JS · ⭐ 48,625      | MIT      | 5798 KB / 0 deps | src/index.js (4 files / 564 lines, 0 ext)  | Clean (pass to Shield)|
| moment/moment (c2a703a4d84a) | JS · ⭐ 47,851      | MIT      | 23264 KB / 1 dep | moment.js    (1 file / 5917 lines, 0 ext)  | 1 config clue         |
```

### 2. Inspect Real Entry APIs & Exact Minimal Copy List (`extract`)

Want only `pallets/click`'s terminal text formatting without pulling in the whole framework?

```bash
python skills/repo-pick/scripts/scout_github.py extract pallets/click --entry src/click/formatting.py
```

Real verified run (`656c391b60c9`, **3 REST calls + 7 static raw fetches**, automatically isolating parent `src/click/__init__.py` so barrel re-exports don't drag in the entire package; pass `--follow-parent-init` to expand it):

- **Minimal closure (`COMPLETE`, 5 files / 1,327 lines / 0 external runtime deps)**:
  1. `src/click/formatting.py` (329 lines)
  2. `src/click/_textwrap.py` (102 lines)
  3. `src/click/_compat.py` (590 lines)
  4. `src/click/_base_utils.py` (14 lines)
  5. `src/click/_winconsole.py` (292 lines)
- **Source-extracted public APIs**:
  `measure_table(rows)`, `iter_rows(rows, col_count)`, `wrap_text(text, width, initial_indent, subsequent_indent, preserve_paragraphs)`, `class HelpFormatter (__init__, write, indent, dedent...)`, `join_options(options)`.

> Supports Python root/`src` layouts, ignores `if TYPE_CHECKING:` type-only imports, backfills `__init__.py` re-export signatures, and resolves root `tsconfig.json` `paths`, root `package.json` `exports` entry points, and `#imports` subpath aliases. `SyntaxError` or dynamic imports are always flagged honestly as `UNKNOWN` / `PARTIAL`.

---

## Companion Security Gate: `Repo Shield`

`Repo Pick` focuses strictly on **finding, comparing, verifying APIs, and mapping minimal extractions** (with a lightweight prompt-injection self-defense shell, never emitting a security green light). Before cloning, installing, or copying code, shallow-clone the exact 40-char Commit SHA into an isolated folder and run the standalone companion skill **`Repo Shield`** ([`skills/repo-shield/SKILL.md`](skills/repo-shield/SKILL.md)):

- Audits prompt injection (including non-root `references/*.md`, `.windsurf/`, SVGs, and invisible Unicode), `package.json` lifecycle hooks, `setup.py` AST, `.claude/` / `.mcp.json` / `.vscode/` / `.devcontainer/` / `.husky/` / `.gitmodules`, and `--expect-sha` commit pinning; probes local pro AST scanners (`SkillSpector` / `agent-audit` / `agent-scan`) read-only and outputs `APPROVE` / `CAUTION` / `REJECT`.
- Field-calibrated on `express`, `requests`, `anthropics/skills`, `flask`, `click`, and `axios`; author-built offline adversarial regression suite (*not an independent third-party benchmark*): **69/69 PASS** (55/55 malicious, 0/9 benign high-severity false alarms, 5/5 calibration).

---

## Quick Install

Two completely self-contained, independently installable Agent Skills in one repo:

- **WorkBuddy**: Download `repo-pick-workbuddy.zip` and/or `repo-shield-workbuddy.zip` from [Releases](https://github.com/wxwaijh/repo-pick/releases) (`SKILL.md` at ZIP root) and import directly.
- **Claude Code**: `cp -r skills/repo-pick skills/repo-shield ~/.claude/skills/`
- **Codex / Agent Skills Standard**: `cp -r skills/repo-pick skills/repo-shield ~/.agents/skills/`

---

## Verification & Supply Chain

Every GitHub Release uses SHA-pinned GitHub Actions with isolated `build` and zero-checkout `publish` jobs, deterministic cross-OS ZIPs, control-plane SHA-256 verification, dual AST-verified CycloneDX 1.5 SBOMs, `SHA256SUMS.txt`, and GitHub Artifact Attestation across all artifacts:

```bash
gh attestation verify repo-pick-workbuddy.zip -R wxwaijh/repo-pick \
  --signer-workflow wxwaijh/repo-pick/.github/workflows/release.yml \
  --source-ref refs/tags/v2.1.0

gh attestation verify repo-shield-workbuddy.zip -R wxwaijh/repo-pick \
  --signer-workflow wxwaijh/repo-pick/.github/workflows/release.yml \
  --source-ref refs/tags/v2.1.0
```

Local full verification gates:

```bash
python -B -m unittest discover -s tests -v
python -B tools/run_security_eval.py
python -B tools/build_workbuddy_zips.py --out-dir dist
python -B tools/validate_skill.py skills/repo-pick --zip dist/repo-pick-workbuddy.zip
python -B tools/validate_skill.py skills/repo-shield --zip dist/repo-shield-workbuddy.zip
python -B tools/generate_sbom.py --zip dist/repo-pick-workbuddy.zip --skill-dir skills/repo-pick --out dist/repo-pick.cdx.json
python -B tools/generate_sbom.py --zip dist/repo-shield-workbuddy.zip --skill-dir skills/repo-shield --out dist/repo-shield.cdx.json
python -B skills/repo-shield/scripts/repo_safety.py skills/repo-pick --strict
python -B skills/repo-shield/scripts/repo_safety.py skills/repo-shield --strict
```

---

## Honest Boundaries

1. **`Repo Pick` completion is not a security approval**: Always hand off the pinned Commit SHA to `Repo Shield` before cloning, installing, or copying code.
2. **Static analysis limits**: Static import/AST resolution cannot cover runtime dynamic loaders or heavy metaprogramming; `SyntaxError` and dynamic imports are always flagged `UNKNOWN` / `PARTIAL`.
3. **License**: MIT ([LICENSE](LICENSE)). See [AGENTS.md](AGENTS.md) and [LESSONS.md](LESSONS.md).
