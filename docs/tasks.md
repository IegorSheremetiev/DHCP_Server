# Commissioning server development

[GitHub issue #1](https://github.com/IegorSheremetiev/DHCP_Server/issues/1) tracks the first implementation. The local development branch is `feature/single-client-dhcp`.

| Work | Deliverable | Acceptance |
| --- | --- | --- |
| Define the commissioning topology, protocol subset and ownership rules | [Architecture](architecture.md) and [requirements](requirements.md) | A1–A8 |
| Implement the BOOTP/DHCP wire format and one-client lease policy | `quickdhcp/protocol.py` | A1–A6 |
| Implement command-line configuration, UDP transport, diagnostics and shutdown | `python -m quickdhcp` | A1, A2, A6, A7 |
| Exercise wire behavior, boundary conditions and operator errors | Automated tests under `tests/` | A1–A7 |
| Exercise real-client acquisition and connectivity | Linux virtual Ethernet integration test | A2, A7, part of A8 |
| Verify installation and commissioning on physical host/target combinations | [Operator procedure and validation record](testing.md) | A8 |

## Interface isolation

[GitHub issue #3](https://github.com/IegorSheremetiev/DHCP_Server/issues/3) tracks criterion A9 in branch `feature/interface-scoped-dhcp`. Work includes exact address-to-adapter resolution, OS-specific input and output scoping, fail-closed startup and an isolated two-link regression that checks for responses on the wrong segment.
