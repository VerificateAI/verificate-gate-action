# 🛡️ Verificate Gate — AI Code Security & Merge Gate for GitHub

**Stop AI-introduced security flaws, leaked secrets, invented APIs, and fake tests before they merge.**

Verificate Gate is a zero-setup GitHub Action and hosted [MCP server](https://verificate.ai/gate/) that automatically reviews every pull request for **cybersecurity vulnerabilities, AI hallucinations, placeholder/mock code, and ISO/IEC 5055 + ISO/IEC 25010 defects**. Deterministic veto checks run first and cannot be overridden by any LLM; a **Claude Haiku 5.5** security & engineering review checks everything that survives.

**Nothing is executed** — your code is analysed statically, never run. Free to start (**100 validations/month**, no signup, no credit card).

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Verificate%20Gate-2ea44f?logo=github)](https://github.com/marketplace/actions/verificate-gate)
[![OWASP Benchmark](https://img.shields.io/badge/OWASP%20Benchmark-314--File%20Study-2ea44f)](https://verificate.ai/articles/ai-code-review-benchmark/)
[![Benchmark](https://img.shields.io/badge/AI%20self--review%200%2F6%20%E2%86%92%20Gate%206%2F6-2ea44f)](https://github.com/VerificateAI/verificate-mcp-quickstart/blob/master/COMPARISON.md)
[![Free Tier](https://img.shields.io/badge/Free-100%20validations%2Fmo%2C%20no%20signup-2ea44f)](https://verificate.ai/gate/)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f.svg)](LICENSE)

**[30-Second Quickstart](#-30-second-quickstart) · [What It Blocks](#-cybersecurity--ai-code-threats-it-blocks) · [Strict Security Mode](#-strict-security-mode-fail-closed) · [Benchmarks](#-independent-benchmarks) · [Verify in 60s](#-verify-it-works-in-60-seconds) · [Docs](https://verificate.ai/docs/gate/) · [Trust & Security](https://verificate.ai/security/)**

---

## ⚡ 30-Second Quickstart

### Option 1: Gate Every GitHub Pull Request (No Signup, No API Key)

Add **`.github/workflows/verificate-gate.yml`** to your repository:

```yaml
# .github/workflows/verificate-gate.yml
name: Verificate Gate
on:
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write
  id-token: write      # claims your repo's own free quota via signed GitHub OIDC

jobs:
  verificate-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: VerificateAI/verificate-gate-action@v1
```

That's it. The next pull request is reviewed automatically and gets a plain-English security verdict, severity-ranked findings, and an **Auto-fix prompt** for your coding agent. To remove it, delete the file.

> **Protect your main branch:** Commits pushed straight to `main` bypass PR checks. Under **Settings → Branches**, enable **Require a pull request before merging** and require status check **`Verificate Gate / verificate-gate`**.

### Option 2: Gate Code Inside Your Editor Before the PR Exists (MCP)

Pair CI gating with real-time in-editor gating via the hosted [Verificate MCP server](https://github.com/VerificateAI/verificate-mcp-quickstart) (`https://mcp.verificate.ai/mcp`, **100 free validations/month**, no signup):

```bash
# Claude Code (one command)
claude mcp add --transport http verificate https://mcp.verificate.ai/mcp
```

Works with **Claude Code, Cursor, Windsurf, GitHub Copilot, Gemini CLI, Cline, Aider, and Codex**. See [verificate.ai/docs/gate](https://verificate.ai/docs/gate/) for Cursor, Windsurf, and LangGraph setup.

---

## 🔒 Cybersecurity & AI-Code Threats It Blocks

AI coding assistants ship fluent, syntactically valid code that introduces high-impact vulnerabilities and silent failures faster than humans can review. Verificate Gate combines **deterministic security vetoes** with **ISO/IEC 5055 static & semantic review**:

| Threat / Failure Mode | How Verificate Gate Stops It | Enforcement |
|---|---|---|
| **Secrets written to logs (`CWE-532`)** | Detects passwords, API keys, access tokens, and access codes passed to log/console sinks across **10 languages** (Python, JS/TS, Java, Go, Rust, C#, PHP, Ruby, Swift, Kotlin). | **Deterministic veto** (cannot be overridden) |
| **Injection & RCE (`CWE-78`, `CWE-89`, `CWE-22`)** | Combines taint-reachability analysis (distinguishing untrusted network input from operator CLI args/config to eliminate dev-tool false positives) with Claude Haiku 5.5 security review. | **ISO 5055 security block** |
| **Hallucinated / invented APIs & stdlib calls** | Catches calls to nonexistent Python standard-library APIs deterministically and nonexistent third-party SDK methods/resources during model review (reducing runtime breakage and slopsquatting risk). | **Deterministic veto + model check** |
| **Prompt-injected or tampered AI agent rules** | In `strict` mode, automatically reviews `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.cursorrules`, `.claude/`, `.cursor/`, and `.github/instructions/` so malicious instructions cannot steer future AI commits. | **Strict mode documentation gate** |
| **Fake implementations, stubs & auth bypasses** | Flags `FIXME`s, mocks (`mock: true`), hardcoded returns, empty catches, and incomplete authentication checks presented as production code. | **Deterministic veto + model check** |
| **Reward-gamed / self-passing tests** | Catches tests written purely to turn CI green (e.g., `assert True` or assertions that cannot fail). | **Deterministic veto** |
| **Unreviewed code, binary smuggling & CI bypass** | In `strict` mode, fails closed on compiled binaries/archives, non-UTF-8/over-1 MB files, moved PR heads (TOCTOU), truncated 3,000-file lists, files over `max-files`, and gate outages; reads `.verificate/rebuttals.md` only from the **base branch**. | **Fail-closed strict gate** |

---

## 🧠 How It Works

1. **Deterministic veto checks run first** — secrets in logs (`CWE-532`), invented Python standard-library calls, placeholders/mocks presented as done, reward-gamed tests, and evidence-free claims. Same input, same result; **no LLM output can override a veto**.
2. **Claude Haiku 5.5 review** evaluates everything that passes against **ISO/IEC 5055** (security, reliability, performance efficiency, maintainability) and **ISO/IEC 25010**, including third-party SDK verification and reachability-aware security analysis. High/critical security and API defects block the merge.
3. **One verdict per file, with a receipt** — every review returns a structured decision (`approved`, `approved_with_conditions`, `rejected`, or `incomplete`) plus actionable remediation steps and an **Auto-fix prompt** your coding agent can apply in one pass.

### What Appears on Your Pull Request

> ### 🛡️ Verificate Gate
> | File | Verdict | Detail |
> |---|---|---|
> | `payment.py` | ❌ **REJECTED** | vetoed by `code_reality_gate` |
> | ↳ | Placeholder detected: **FIXME** comment indicating broken code | |
> | ↳ | `stripe.Refund.create_partial` **does not exist** in the Stripe SDK | |
> | ↳ | Missing idempotency key in a financial transaction | |
>
> **A deterministic reality gate vetoed a change — fix the findings above and push again.**

Every rejected PR also includes a collapsible **How to fix** section and a ready-to-paste **🤖 Auto-fix this PR** prompt for Copilot, Claude Code, or Cursor.

---

## 📊 Independent Benchmarks & Field Results

- **314-file OWASP Benchmark vs Semgrep OSS, SonarQube Community & plain LLM review:** Full methodology, results, false-positive rate on shipped open-source code, and honest limitations — [Read the 314-file benchmark study →](https://verificate.ai/articles/ai-code-review-benchmark/)
- **November 2026 frozen benchmark (Claude Haiku 5.5):** Across 12 cases × 3 runs (36 reviews), unsafe approvals dropped from **6/36 to 0/36** while **12/12 clean controls** remained approved — [Method & numbers →](https://github.com/VerificateAI/verificate-mcp-quickstart/blob/master/BENCHMARK_2026-11.md)
- **AI self-review vs Verificate Gate:** A frontier model asked to review its own PR caught **0 of 6** planted defects (a nonexistent Stripe API and a self-passing test); Verificate Gate caught **6 of 6** — [Reproduce the benchmark →](https://github.com/VerificateAI/verificate-mcp-quickstart/blob/master/COMPARISON.md)
- **Production dogfooding:** **3,844** Gate reviews across **54** internal repositories (7 Oct – 10 Nov 2026), catching and fixing **943** rejected changes before merge; pre-launch `CWE-532` secret-logging check validated across **34,849** real open-source files.

---

## 🛡️ Adopting Safely: Three Modes for Any Risk Posture

### 1. Watch Mode (Zero Risk Rollout)
Comment findings on every PR without blocking merges:

```yaml
      - uses: VerificateAI/verificate-gate-action@v1
        with:
          fail-on: off
```

### 2. Blocking Mode (Default — `fail-on: reject`)
Blocks merges on vetoes and rejections, while **failing open** on transient network outages or free-tier exhaustion so external issues never block your team:

```yaml
      - uses: VerificateAI/verificate-gate-action@v1
        with:
          fail-on: reject
          verificate-api-key: ${{ secrets.VERIFICATE_API_KEY }} # optional private quota
```

### 3. Strict Security Mode (Fail-Closed)
Use **`fail-on: strict`** for security-critical repositories and required org-wide branch protection checks where **no unreviewed code may ever merge**:

```yaml
name: Verificate Gate (Strict)
on:
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write
  id-token: write

jobs:
  verificate-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: VerificateAI/verificate-gate-action@v1
        with:
          verificate-api-key: ${{ secrets.VERIFICATE_API_KEY }}
          fail-on: strict
          max-files: 50
```

**What `fail-on: strict` enforces:**
- Fails closed unless **every** changed non-prose file is reviewed and explicitly approved (`valid: true`).
- Blocks on gate errors, API key/quota refusals, incomplete reviews, files over `max-files`, or GitHub's 3,000-file API ceiling.
- Reviews every changed file except plain prose/media (`.md`, `.rst`, `.txt`, images, fonts, audio/video) — unknown/missing extensions (`Makefile`, `Dockerfile`, YAML, JSON) are reviewed, never skipped.
- Reviews AI agent instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.cursorrules`, `.claude/`, `.cursor/`, `.github/instructions/`, `.verificate/`) as documentation.
- Blocks compiled binaries, archives (`.so`, `.dll`, `.exe`, `.jar`, `.wasm`, `.zip`, `.tgz`, etc.), NUL-byte/non-UTF-8 files, and >1 MB unreadable files.
- Blocks non-`pull_request` events and blocks if the PR head SHA moves mid-run (prevents TOCTOU race conditions).
- Reads `.verificate/rebuttals.md` **only from the base branch** (a PR cannot overrule its own findings) and disables client-derived reachability hints.

---

## ✅ Verify It Works in 60 Seconds

After adding `.github/workflows/verificate-gate.yml`, confirm your gate and branch protection work end-to-end by opening a throwaway PR with this test file (`test_gate_smoke.py`):

```python
import logging

def login(password: str) -> bool:
    # FIXME: replace placeholder auth check
    logging.info(f"User login password={password}")
    return True
```

You should see:
1. The **Verificate Gate / verificate-gate** check turn **red** (`vetoed by secret_logging, code_reality_gate`).
2. A PR comment listing the `CWE-532` secret-logging veto, placeholder `FIXME`, authentication bypass, and an Auto-fix prompt.
3. Once you remove the test file (or fix it) and push, the check turns **green**.

---

## ⚙️ Settings & Outputs

### Inputs (`with:`) — All Optional

| Setting | Default | Description |
|---|---|---|
| `verificate-api-key` | — | Optional private key for a dedicated quota (free 30-day key, no card: [verificate.ai/auth/signup](https://verificate.ai/auth/signup)). Add as repo secret `VERIFICATE_API_KEY`. |
| `fail-on` | `reject` | `reject` = block on veto/rejection, fail open on gate errors; `off` = comment only; `strict` = fail closed unless every changed file is reviewed and approved. Unrecognised values safely fall back to `reject`. |
| `max-files` | `25` | Maximum changed code files reviewed per PR (`1`–`300`). Files beyond the limit are noted on the PR (and block in `strict` mode). |
| `mcp-url` | `https://mcp.verificate.ai/mcp` | Point to your own self-hosted or private Verificate deployment so code never leaves your infrastructure. |

### Outputs (`steps.<id>.outputs.`)

Use step outputs to auto-label rejected PRs, notify Slack/Teams, or feed security dashboards:

| Output | Value |
|---|---|
| `verdict` | `approved` / `rejected` / `vetoed` / `error` |
| `files_reviewed` | Number of changed code files successfully reviewed |
| `files_errored` | Number of files skipped due to transient errors, quota, or unreadable content |
| `files_dropped` | Number of files beyond `max-files` left unreviewed |

```yaml
      - uses: VerificateAI/verificate-gate-action@v1
        id: gate
      - if: steps.gate.outputs.verdict == 'vetoed'
        run: echo "A deterministic security/reality gate vetoed this change."
```

---

## 🔐 Security, Privacy & Data Handling

- **Least-privilege permissions:** Requires only `contents: read` (read changed files), `pull-requests: write` (post/update PR summary comment), and optionally `id-token: write` (signed GitHub OIDC token proving repo identity for its own free quota).
- **Isolated execution:** Runs Python in isolated mode (`python -I`) and loads internal modules by absolute action path so an untrusted PR cannot hijack imports inside a runner holding `GITHUB_TOKEN`.
- **Static analysis only — no code execution:** Changed file contents are sent over HTTPS (TLS) for review; your code is never executed and `GITHUB_TOKEN` never leaves the GitHub runner.
- **Zero-egress / self-hosted option:** Set `mcp-url` to your private Verificate deployment for sovereign / in-house environments.
- **Compliance & trust documentation:** Full details on SOC 2 Trust Services Criteria, ISO/IEC 27001:2022 control framework, data residency (AU/US), and sub-processors at [verificate.ai/security](https://verificate.ai/security/).
- **Version pinning:** Use `@v1` for automatic minor/security fixes, or pin a full commit SHA for immutable supply-chain builds.

---

## ❓ FAQ

- **How does the free tier work in CI?** With `id-token: write`, the action uses a signed GitHub OIDC JWT to meter per repository rather than per shared GitHub runner IP (which avoids unrelated repos exhausting your quota). You can also grab a free dedicated API key (no card) at [verificate.ai/auth/signup](https://verificate.ai/auth/signup).
- **Do pull requests from forks get reviewed?** Yes. GitHub withholds repository secrets from fork PRs, but OIDC (`id-token: write`) still works cleanly without exposing any secret.
- **What if Verificate is temporarily unreachable or quota is hit?** In default `reject` mode, the action retries transient failures (honouring `Retry-After`) and then **fails open** with a clear notice so your merges are never blocked. In `strict` mode, it **fails closed** by design.
- **How do we contest a false positive?** Merge a proof-backed entry to `.verificate/rebuttals.md` on the base branch citing the spec, reference pattern, or invariant. The gate reads rebuttals only from the **base branch** (so an unreviewed PR can never self-overrule its own findings) and overturns sound rebuttals on subsequent runs.
- **Where can I read full documentation?** See [verificate.ai/docs/gate](https://verificate.ai/docs/gate/) and the [Verificate Gate overview](https://verificate.ai/gate/).

---

*Verificate Gate — the AI code security & merge gate. [verificate.ai/gate](https://verificate.ai/gate/) · [Docs](https://verificate.ai/docs/gate/) · [Security](https://verificate.ai/security/) · [MCP Quickstart](https://github.com/VerificateAI/verificate-mcp-quickstart)*
