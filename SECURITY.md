# Security Policy

## Reporting a vulnerability

If you discover a potential security issue in this project, notify AWS/Amazon Security via the
[vulnerability reporting page](https://aws.amazon.com/security/vulnerability-reporting/).
Please do **not** create a public GitHub issue.

## Scope notes for deployers

This sample deploys into **your** AWS account and hosts nothing public by design:

- The HTTP API is IAM-authorized (SigV4); there are no API keys, passwords, or user directory.
- The dashboard binds `127.0.0.1` only, behind a per-launch token (CONTRACT §8.2).
- The GitHub webhook route is the one non-IAM ingress; it authenticates every delivery with an
  HMAC signature and fails closed (CONTRACT §6.2).
- Agents run with least-privilege, per-harness IAM roles and no git credentials; the platform
  pushes branches and opens PRs, and nothing ever merges automatically (CONTRACT §0).

Reports about misconfigurations of a *deployment* (over-broad IAM, a leaked webhook secret)
are welcome too, but fixes there usually belong in your account rather than this code.
