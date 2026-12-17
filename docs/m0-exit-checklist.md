# M0 Exit Readiness Checklist

**Status (2026-12-10): M0 open.** PASS requires cited evidence. SKIP and BLOCKED identify unverified requirements. The acceptance threshold remains **≥203 passed and ≤10 skipped**, with zero PostgreSQL skips. See the closeout actions and approval requests for owners and required actions. Use the foundation evidence and approved external sequence.

The v1.1 amendment makes this a production and release acceptance checklist under Gates B and C. Gate A allows dependency-ready development while these obligations remain open.

## A. M0 deliverables (from M0 package §3)
| # | Deliverable | Status | Evidence |
|---|-------------|--------|----------|
| A1 | M0.1 Architecture baseline + ADR/PO registers | PASS | `final-architecture-approval.md`; registers |
| A2 | M0.2 Canonical contracts + fixtures | PASS | `docs/contracts/*`; fixtures |
| A3 | M0.3 Collector v1 + replay/idempotency | PASS | `tests/test_collector_http_contract.py` |
| A4 | M0.4 Tenant isolation + RLS + cross-tenant suite | Locally verified | v22 real PostgreSQL and restricted-role evidence. Required CI evidence pending. |
| A5 | M0.5 Health/readiness | PASS | `backend/main.py` |
| A6 | M0.6 CI/CD + 5 green runs | Awaiting external evidence | Workflow updated locally. Confirm remote default and authorize protected main. Five consecutive qualifying main runs pending. |
| A7 | M0.7 SBOM + Trivy + signing | BLOCKED | Foundation Trixie has 47 high matches. The isolated minimal Trixie candidate has 10 high matches and also fails the existing gate. Keep qualified Trixie. Qualifying CI artifact, authorized publication and signature evidence remain pending. Exact-image evaluation. |

## B. Security gates G1–G6
| Gate | Requirement | Status | Evidence needed |
|------|-------------|--------|-----------------|
| G1 | RLS + tenant context | Locally verified | Real PostgreSQL and `sentinel_app` evidence in the foundation record. |
| G2 | Cross-tenant SELECT/INSERT/UPDATE/DELETE blocked | Locally verified | `tests/test_postgres_rls.py` with real PostgreSQL. |
| G3 | No hardcoded secrets | Awaiting external evidence | Historical local scan is in §J. Qualifying CI secret scan for the submission is pending. |
| G4 | SBOM + no known criticals | BLOCKED | Rebuilt local Trixie scan had zero critical and 47 high matches. The full high/critical gate applies to the release image. |
| G5 | Replay/idempotency verified | PASS | contract tests |
| G6 | Health/readiness green | PASS | `/health`,`/health/ready`,`/ready` |

## C. Specific verifications
- **PostgreSQL restricted runtime, migration and rollback checks:** Locally verified. CI will collect executed PostgreSQL cases and policy inventory.
- **Collector auth, replay and audit immutability:** Previously locally verified. The real PostgreSQL handover records restricted-role audit and isolation evidence.
- **TLS, secrets and KMS:** Local deployment transports and tenant-bound Vault Transit implemented. Deployment DNS/SANs, trust and renewal, least-privilege external workload identities, Vault database credential rotation, production key custody, recovery and Platform/Security evidence remain open.
- **SBOM, Trivy and signature:** Awaiting external evidence for the submitted revision. XC-03/IPSA disposition and qualifying high/critical scan remain blocking.
- **Five consecutive CI runs:** Awaiting protected main confirmation and five runs with zero PostgreSQL skips.

## D. Redpanda / Kafka (scope discipline)
- **Mandatory for M0 exit:** Kafka **adapter** + **replay/idempotency** verification (no live broker required). Status: PASS (`test_infrastructure_adapters.py`, contract tests).
- **Optional for M0 exit:** operational broker deployment/publishing. Previously verified in the isolated pipeline. The two end-to-end broker/search tests are recorded separately from the required PostgreSQL suite.
- **Action:** do not expand M0 scope to require a live broker.

## E. Test threshold reconciliation
- The historical isolated source baseline was 299 passed, zero skipped. The historical artifact regression was 291 passed, zero skipped in its scope.
- Use the new source and service verification in the foundation evidence. Local results satisfy the local evidence requirement. CI still requires zero skips for the required PostgreSQL suite and evidence from five qualifying runs.

## F. Human approvals
- Infrastructure (Platform Lead/Ops), Security (XC-03/IPSA), CI/CD (Platform Lead), Formal M0 authorization (Founder). All REQUIRED.

**Exit rule:** A (all PASS), B (all PASS), C (all PASS), D (adapter PASS; broker optional), E (0 PG skips), F (all approvals) — only then M0 complete.

## G. Reproduction commands

Run the required PostgreSQL selection against a disposable PostgreSQL instance with a real bootstrap identity and the application roles created as in [CI](../.github/workflows/ci.yml).

```bash
.venv/bin/python -m pytest -q -m "postgresql and not redpanda and not opensearch" --junitxml=postgres-results.xml
```

Required evidence is a nonempty JUnit report with zero PostgreSQL skips, the runtime-role probe (`postgres-runtime-role.txt`) and policy inventory, five qualifying main runs, SPDX, Trivy SARIF and digest-bound Cosign output.

## H. Setup and trust

Use the development Compose file for development only. Deployment uses provisioned TLS identities, private secret files and the [deployment transport template](../infra/deployment/transport.env.example). Use `sentinel_owner` for migrations and `sentinel_app` with NOBYPASSRLS for runtime.

## I. RLS inventory

The v22 acceptance record includes the restricted-role policy export and signed workload checks. The qualifying CI run must export its own policy inventory.

## J. Historical pre-v22 local supply-chain execution
| Tool | Local run | Result |
|------|-----------|--------|
| gitleaks | yes | 1 finding, unrelated `.kilo/worktrees/...` only |
| pip-audit | yes | PASS — "No known vulnerabilities found" (backend/requirements.txt) |
| syft (SBOM) | no (not installed) | NOT RUN |
| trivy | no (not installed) | NOT RUN |
| cosign | no (not installed) | NOT RUN |
| docker build | yes | PASS — `sentinel-ai:m0` built (local) |
| GitHub Actions | no | NOT RUN (no CI execution) |

**Note:** configured ≠ executed. No CI/tool result is claimed as passed.
