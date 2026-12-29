---
name: tunnel-protocol
description: Modify or review Carrothole control API, wire format, host, connector, routing, and security behavior.
---

# Tunnel protocol work

Read `AGENTS.md`, `docs/protocol.md`, `docs/threat-model.md`, and `docs/correctness.md`.

Preserve transport/listener separation, crypto/admission invariants, bounded reads,
and explicit cancellation and cleanup across both transports. Map protocol or security
changes to behavior tests and mutation witnesses in `scripts/check-rust.sh`, and run
`sh scripts/check-rust.sh` and `sh scripts/check-image.sh`.
