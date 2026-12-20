# Security policy

MiniRMM runs as root on every host it manages, so a flaw in it can matter a lot. Thank you for reporting one privately.

## Reporting a vulnerability

Please **don't open a public issue** for a security problem. Use GitHub's private reporting instead:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Say what you found, how to reproduce it and what an attacker could do with it.

You should hear back within a week. Once a fix is released, the advisory is published with credit to you, unless you'd rather not be named.

## Supported versions

MiniRMM is alpha software. Only the **latest release** gets security fixes. Update agents through a rollout from the dashboard once the server is updated.

## What is in scope

Anything in this repository: the server, the agent, the installers, the release signing and the workflows. Some examples of what matters most:

- an agent or anyone on the network getting admin access to the dashboard, or one agent acting as another;
- running commands on a host without an admin's approval, or past the safeguards (approvals, the console and script switches, authenticator codes);
- an agent installing an update that isn't signed with a trusted key;
- secrets (Proxmox tokens, SMTP passwords, webhook secrets) leaking from the database, backups, logs or pages.

Out of scope: problems that need an admin account and its authenticator, or root on the server, unless they cross a line the design draws (for example, the remote console's per-host refusal).

## The security model in brief

- Agents and the server use mutual TLS with the server's own certificate authority. The CA's name constraints are fixed when it is created.
- Admins sign in with a password and TOTP. Pages use CSRF tokens and a strict content security policy.
- Agents only install releases signed with a key built into them. Signed releases are built and signed by GitHub Actions after the maintainer's approval; the signing key is kept in a protected GitHub environment.
- The audit reports are in [docs/security-audit.md](docs/security-audit.md).
