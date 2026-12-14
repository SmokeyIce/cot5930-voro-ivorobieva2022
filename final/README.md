# Autonomous Linux Security Auditor

A defensive, agentic application that audits **this Linux host's** security
configuration, explains findings with evidence, and can apply one bounded,
low-risk demo fix only after explicit user approval (with verification).

Built for a Security Engineering with Generative AI project. It is
deliberately distinct from Lab 10.1 (threat-intelligence lookups): this
project inspects local host configuration posture only. No IP/domain/URL
reputation, no VirusTotal-style APIs, no offensive scanning.

## Architecture

```
User prompt
   │
   ▼
OpenCode (MCP client + agent) ─── Ollama qwen3:8b (local, 127.0.0.1:11434)
   │  MCP over stdio (opencode.json, codemode: false)
   ▼
auditor/server.py  (custom MCP server, Python FastMCP)
   │
   ├── auditor/audits.py       read-only checks + deterministic run_security_audit
   ├── auditor/report.py       counts/report computed in Python, not by the LLM
   └── auditor/remediation.py  ONE allowlisted demo fix, backup + verify
```

Skills (`.opencode/skills/`, loaded by description when relevant):

- `linux-security-audit` — full audit workflow and reporting rules
- `ssh-hardening-review` — SSH configuration review, lockout-safe advice
- `account-and-privilege-review` — users, UID 0, sudo/docker groups

## Free/local stack — no paid APIs, no keys

| Piece | Choice |
|---|---|
| LLM | Ollama `qwen3:8b` (local; tool-calling capable) |
| Agent/client | OpenCode (discovers local Ollama automatically) |
| Editor/debug | VS Code |
| Language/deps | Python 3.12 via `uv`; `mcp` SDK + stdlib only; `pytest` |
| External APIs | **None required for any feature** |

## Setup

> ⚠️ **Snapshot the VM first** (VirtualBox host UI → machine settings →
> Snapshots → Take). The remediation demo only touches a bundled demo
> file, but the snapshot is your rollback for every experiment.

```bash
# 1. Local model (once)
ollama pull qwen3:8b

# 2. Environment (Python 3.12 is pinned; system Python may be newer)
uv sync

# 3. Verify everything without any LLM
uv run pytest
uv run python -m auditor.cli --tool audit_ssh_config
uv run python -m auditor.cli --format markdown

# 4. Use it from OpenCode (in this directory)
opencode            # then pick the ollama/qwen3:8b model if prompted (/models)
opencode mcp list   # should show linux-auditor connected
```

## Example prompts (OpenCode)

- "Audit the SSH configuration."
- "Which local accounts have administrative privileges?"
- "Run a full security audit and prioritize the findings."
- "Check the demo file permissions, propose a fix, and — only after I
  approve — apply and verify it." (first run `chmod 666 demo/app_config.txt`)

## MCP tools

| Tool | Purpose | Changes host? |
|---|---|---|
| `get_system_info` | OS/kernel/host context | No |
| `audit_ssh_config` | Root login, password/key auth, empty passwords, X11, `MaxAuthTries`, allowlists | No |
| `audit_users_and_sudo` | UID 0 anomalies, duplicate UIDs, sudo/wheel/admin/docker membership | No |
| `audit_sensitive_permissions` | Owner/mode allowlist for sshd, sudoers, passwd/shadow, `~/.ssh` | No |
| `run_security_audit` | All of the above, deterministically, with computed counts | No |
| `propose_remediation` | Preview the demo fix (before/after, impact, rollback) | No |
| `apply_approved_remediation` | Apply demo fix to `0600` + `.bak` backup. Gated by OpenCode permission prompt | Demo file only |
| `verify_remediation` | Re-check demo file mode after a fix | No |

There is intentionally **no shell/command-execution tool**.

## Safety model & limitations

- Read-only by default; failures return structured findings, not crashes.
- Password hashes and private keys are never read or returned.
- The LLM never computes report counts — Python does (`auditor/report.py`).
- Remediation approval is enforced by the client's permission prompt
  (`effect: ask` in `opencode.json`), not by trusting model instructions.
- Scope is configuration posture only: no vulnerability/exploit scanning,
  no firewall/service/package checks in the MVP (deferred; this VM has no
  nft/ufw/firewalld binaries, so a firewall check would only ever report
  `not_applicable` here).
- A clean run means "no actionable findings within this scope", not
  "this host is secure".
- Sanitize hostnames/usernames before committing sample reports.

## Tests

```bash
uv run pytest
```

Parser/privilege logic is tested against fixtures
(`tests/fixtures/sshd_config_*.conf`) and temp files, including the
propose → refused-unknown-action → apply → verify remediation cycle.

## Repository layout

```
app.py              entry point: `uv run python app.py [--format markdown|--tool X|--mcp]`
auditor/            audits.py · server.py · remediation.py · report.py · cli.py · findings.py
.opencode/skills/   linux-security-audit · ssh-hardening-review · account-and-privilege-review
demo/               app_config.txt (synthetic demo file for remediation)
tests/              pytest suite + fixtures
opencode.json       model + MCP server + remediation permission gate
reports/            generated reports go here (gitignored; sanitize samples)
screenshots/        place course screenshots here
```
