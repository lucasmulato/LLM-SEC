# LLM-SEC — one-pager (EN)

**What it is:** an execution gateway for AI agents that enforces deterministic, fail-closed, auditable limits *before* any action. It is not a probabilistic intent detector.

## Problem

An agent with tool access can receive a malicious instruction inside a piece of data — a note, an e-mail, a prospect reply. A statistical filter can be wrong. LLM-SEC does not ask "does this look safe?"; it requires **authorization and verification** before `EXECUTE` and denies everything else.

## What it enforces

- Fixed pipeline order: authorization and verification checks before execution.
- Audit ledger with cryptographic provenance (`BOUND(C, X)`).
- Kernel immutability and non-regression on every policy adoption.
- Deterministic arithmetic (no floats) in the underwriting pack.
- Real-estate pack: LTV cap, DSCR floor and two-person authorization.

## Evidence (versioned artifacts)

| Item | Result |
|---|---|
| Unified verification (`reports/verification_verdict.json`, 2026-11-11) | 8/8 stages PASS, `overall_verdict: VERIFIED` |
| Canonical mutations (`reports/mutation_report.md`) | 15/15 rejected |
| Model checking (`reports/tlc_model_checking_report.md`) | TLC, depth 10, 172,020 states |
| Conformance | `CONF-2` reproducible; `CONF-3` bounded model checking |

**Required wording:** "reproducible build (CONF-2); core protocol bounded-model-checked with TLC to depth 10 (CONF-3)". Do not say "formally verified" without attaching the artifact.

## Out of scope

- Host root compromise.
- Truthfulness of external input data (the gateway checks formal constraints, not whether a property is really worth its stated value).
- Unbounded inductive proof (no CONF-4 claim).
- No demo was re-run on this VPS on 2026-11-27: Rust and Docker are not installed here.

## Commercial

**Agent Action Audit**: map the client's agent/tool/MCP permission surface, run prompt-injection and tool-abuse tests, propose a fail-closed policy set, deliver an executive summary. Scope and price **to be set by the founder** — no number published without an explicit decision.

Public contact/link: **to be defined** (see `docs/ONE-PAGER.md` for Portuguese).
