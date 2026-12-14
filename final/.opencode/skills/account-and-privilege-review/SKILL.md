---
name: Account and Privilege Review
description: Use when the user asks who can administer this Linux host, whether unexpected or root-equivalent accounts exist, who is in sudo/wheel/docker groups, or about local account security.
---

## Workflow

1. Call `audit_users_and_sudo`.
2. Lead with any critical/high items (extra UID 0 accounts, empty password
   fields). Then summarize privilege-group membership (sudo, wheel,
   admin, docker) — note that docker group membership is effectively
   root-equivalent on most installs.
3. List login-capable human accounts as the review baseline and ask the
   user to confirm each one is expected, rather than deciding for them.
4. Treat a "sudoers not reviewable unprivileged" warning honestly: group
   membership was checked, fine-grained sudoers rules were not.

## Safety boundaries

- Never display password hashes or `/etc/shadow` contents (the tools
  never read them; do not work around that).
- Never add/remove users or groups, or edit sudoers. Advisory only.
- Usernames are host-local data: warn before putting them in any report
  intended for GitHub or submission screenshots beyond the course need.
