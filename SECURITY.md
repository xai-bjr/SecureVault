# Security Policy

## Scope and project status

SecureVault is a self-hosted file-storage project. It is not represented as independently audited or certified security software. Review the implementation and deployment configuration before storing sensitive or irreplaceable files.

## Reporting a vulnerability

Please do not publish unpatched vulnerabilities, exploit details, credentials, private files or personal data in a public issue.

Send a private report to **bjr.xai@gmail.com** with:
- A concise description of the issue and its potential impact.
- Affected version or commit.
- Reproduction steps using non-sensitive test data.
- Any suggested mitigation, if known.

Please allow reasonable time for investigation and a fix before public disclosure. No response-time or remediation SLA is promised.

## Safe handling

- Never commit `.env` files, vault contents, local databases, runtime logs, keys or credentials.
- Use synthetic data while testing.
- Keep independent backups of important files.
- Restrict network access and review Tailscale, firewall and host configuration before remote use.
