# ArgonMesh Global MCP & A2A Security Index (`argonmesh/security-index`)

[![Live Index](https://img.shields.io/badge/Live_Index-argonmesh.com%2Findex-0ea5e9?style=flat-square)](https://argonmesh.com/index/)
[![Open Rubric](https://img.shields.io/badge/Open_Rubric-v2.0.0_Zero_Pay--to--Score-10b981?style=flat-square)](https://github.com/argonmesh/argonmesh-gate/blob/main/RUBRIC.md)
[![Daily Scan](https://img.shields.io/badge/GitHub_Actions-Daily_Passive_Scan-38bdf8?style=flat-square)](.github/workflows/daily-index-scan.yml)

**100% passive, read-only, deterministic supply-chain security index** auditing public servers from the Official Anthropic MCP Registry (`registry.modelcontextprotocol.io/v0/servers`) and live signed A2A v1.0.1 peers.

- **Browse & Search Live:** https://argonmesh.com/index/
- **Instant 5-Second Local `mcp.json` Auditor (Zero Server Upload):** https://argonmesh.com/index/#mcp-auditor
- **Open Deterministic Rubric v2.0.0 (Reproducible Locally):** https://github.com/argonmesh/argonmesh-gate/blob/main/RUBRIC.md
- **Raw Dataset (`v2.2.0`):** [`data/security-index.json`](data/security-index.json)
- **GitHub Action CI Gate (`Gate v1.5.1` + SARIF 2.1.0):** https://github.com/marketplace/actions/argonmesh-gate-a2a-hybrid-pqc-conformance

## Rubric v2.0.0 Tightening (Community AppSec Feedback)

Following public AppSec review of the initial `v1.0.0` rubric (where triple-miss endpoints still landed in `Standard B`), **`v2.0.0`** enforces two strict supply-chain invariants:

1. **Triple-Miss → `Advisory`:** Any MCP server missing all three of public source repository (`NO_PUBLIC_SOURCE_REPO`), remote auth contract (`UNDECLARED_REMOTE_AUTH_CONTRACT`), and artifact integrity hash/pinning (`NO_CRYPTOGRAPHIC_INTEGRITY_HASH` / `UNPINNED_*`) is graded **`Advisory`** (`0 → 254` / `58.1%` in the initial `437`-endpoint baseline; latest `data/security-index.json` audits **`523`** endpoints: `500` MCP + `23` A2A, avg `85.0`).
2. **No `Standard A` or `Verified A+` Without Integrity Digest:** Servers without an actual cryptographic integrity hash (`fileSha256`) or verified cryptographic signature are capped at **`Standard B`** (latest `data/security-index.json`: `Verified A+: 15`, `Standard A: 22`, `Standard B: 187`, `Advisory: 299`; expanded daily cards live at [argonmesh.com/index/all/](https://argonmesh.com/index/all/)).

## Zero Pay-to-Score · Maintainer Control

- Zero fuzzing, zero exploit payloads, zero probes sent to third-party servers.
- Reaching **`Verified A+`** is **100% free** for any maintainer.
- Need an instant re-scan, A+ badge, or opt-out? Open a [Maintainer Request Issue](../../issues/new/choose) or submit via https://argonmesh.com/index/#opt-out.

## Reproduce Locally

```bash
python3 -B scanner.py --limit 450 --max-pages 15 --out data/security-index.json
```
