# Changelog

## v1.0.0 — 2026-12-31

First versioned shomescale release.

- Self-hosted WireGuard mesh with direct/LAN/NAT traversal and encrypted relay fallback.
- Coordinator directory service with authenticated control plane, policy v3 compiler,
  DNS policy, exit nodes, Serve, SSH certificates, and web/REST API.
- Operations: Prometheus metrics/health, structured logs, hash-chained audit, HA on PostgreSQL,
  packaging (`.deb` + tarball, combined client/coordinator package), state backup/restore, and systemd lifecycle.
- Security remediation train completed (peer auth/ACL/authz, exit, relay, packaging, API/policy/exit lifecycle).
