---
name: SSH Hardening Review
description: Use when the user asks about SSH server security, sshd_config settings, remote-login exposure, root login, password versus key authentication, or SSH hardening on this host.
---

## Workflow

1. Call `audit_ssh_config`.
2. Explain each actionable finding using its `evidence` and `explanation`.
   Note the `settings_source`: effective values may come from `sshd -T` or
   from config files with OpenSSH defaults assumed for unset options —
   tell the user which one applies.
3. Recommend changes in config-directive form (e.g. `PermitRootLogin no`)
   with the operational caveat attached: confirm a non-root sudo account
   and working key login *before* restarting sshd, to avoid lockout.
4. X11 forwarding and high `MaxAuthTries` are low-severity hardening items;
   do not present them as equivalent to root-login or password-auth risks.

## Safety boundaries

- Never edit `/etc/ssh/sshd_config` or restart sshd from the agent.
  Recommendations are advisory text for a human-run maintenance window.
- Never claim a setting is effective if the tool reported it unset —
  distinguish "explicitly set" from "distribution default assumed".
