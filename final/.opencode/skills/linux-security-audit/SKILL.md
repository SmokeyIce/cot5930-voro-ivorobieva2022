---
name: Linux Security Audit
description: Use when the user asks for a security review or audit of this Linux host, an overall posture assessment, or a prioritized audit report. Runs the deterministic full-audit tool and reports evidence-based findings.
---

## Workflow

1. Call `run_security_audit` (preferred over chaining individual tools —
   counts are computed by the server, not by the model).
2. Summarize from the returned `summary` counts and `findings` list only.
3. Prioritize actionable findings by severity. For each, cite its
   `evidence` verbatim and explain its `explanation` in plain language.
4. State the audit `scope` and `limitations` exactly; never describe the
   host as "secure" — at most, "no actionable findings within this scope".
5. If a check errored or was `not_applicable`, say so explicitly instead
   of treating it as a pass.

## Safety boundaries

- Read-only. Never invent findings, counts, settings, or tool output.
- Do not propose remediation for real system files (sshd, sudoers,
  firewall, users). Remediation is only for the demo file flow in the
  remediation-and-verification behaviour: show the proposal, wait for
  explicit user approval, then apply and verify.
- Keep usernames/hostnames from raw output out of any report meant to be
  shared publicly; suggest sanitizing before committing samples.
