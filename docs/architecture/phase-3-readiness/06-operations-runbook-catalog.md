# SENTINEL AI — Phase 3 Readiness Package: Document 6 of 8
## Operations Runbook Catalog

**Package:** Phase 3 Readiness Package
**Document:** 6/8 — Operations Runbook Catalog
**Source:** `docs/architecture/phase-2/operations-and-resilience-architecture.md` §12
**Status:** Validated; 10 runbooks defined with automation targets.

---

## Runbook Catalog Overview

| Runbook ID | Trigger Alert | Severity | Automation Level | Target Phase |
|------------|---------------|----------|------------------|--------------|
| **RB-001** | IngestionDown | SEV-1 | Semi-auto (diagnose → suggest) | M2 |
| **RB-002** | IngestionLatencyHigh | SEV-2 | Auto (scale API pods) | M2 |
| **RB-003** | KafkaConsumerLagHigh | SEV-2 | Auto (scale consumers) | M2 |
| **RB-004** | DetectionLagHigh | SEV-2 | Semi-auto (diagnose rules) | M3 |
| **RB-005** | AlertDeliveryFailing | SEV-1 | Auto (failover channel) | M3 |
| **RB-006** | DatabaseUnavailable | SEV-1 | Manual (failover) | M5 |
| **RB-007** | SearchUnavailable | SEV-3 | Auto (disable search, fallback DB) | M3 |
| **RB-008** | AIProviderUnavailable | SEV-3 | Auto (disable AI, notify) | M4 |
| **RB-009** | DiskSpaceCritical | SEV-2 | Auto (cleanup, expand) | M2 |
| **RB-010** | CertificateExpiring | SEV-4 | Auto (renew) | M2 |

---

## Runbook Template (Standard Format)

```markdown
# RB-XXX: Alert Name

**Trigger:** [Alert condition with metric/query]
**Severity:** SEV-X
**Owner:** [Team/Role]
**Estimated Resolution:** [X min]
**Automation Level:** [Manual / Semi-auto / Auto]
**Dependencies:** [Other runbooks, systems]

## Diagnosis (Automated Checks)
1. [Metric query / log pattern / diagnostic script]
2. [Metric query / log pattern / diagnostic script]
3. [Metric query / log pattern / diagnostic script]

## Mitigation Steps
- [ ] Step 1: [Automated script / Manual action] — [Command/Link]
- [ ] Step 2: [Automated script / Manual action] — [Command/Link]
- [ ] Step 3: [Verification: metric returns to normal] — [Query]

## Escalation Path
- If not resolved in [X min] → Escalate to [Role/Team]
- If [condition] → Escalate to [Role/Team]

## Post-Incident Actions
- Root cause analysis due: [48h]
- Action items tracked in: [Jira/GitHub Project]
- Runbook update required: [Yes/No]

## References
- Architecture: [Workstream doc section]
- Dashboard: [Grafana/Link]
- Related Runbooks: [RB-XXX, RB-YYY]
```

---

## Detailed Runbooks

### RB-001: IngestionDown
**Trigger:** `rate(sentinel_events_ingested_total[5m]) == 0` for any tenant
**Severity:** SEV-1
**Owner:** Platform On-Call
**Automation:** Semi-auto

**Diagnosis:**
1. Check API pod health: `kubectl get pods -l app=sentinel-api`
2. Check Kafka connectivity: `kafka-broker-api-versions --bootstrap-server $KAFKA`
3. Check PostgreSQL connections: `SELECT count(*) FROM pg_stat_activity WHERE datname='sentinel'`
4. Check workload key status: `SELECT count(*) FROM event_workload_keys WHERE status='active'`

**Mitigation:**
- [ ] If API pods down: `kubectl rollout restart deployment/sentinel-api`
- [ ] If Kafka unreachable: Verify network policies; check Kafka broker logs
- [ ] If DB connections exhausted: Check for connection leak; restart API pods
- [ ] If no active workload keys: Provision new keys via PS-03 admin API
- [ ] Verify: `rate(sentinel_events_ingested_total[5m]) > 0`

**Escalation:** 5 min → Platform Lead; 15 min → Engineering Manager

---

### RB-002: IngestionLatencyHigh
**Trigger:** `histogram_quantile(0.99, rate(sentinel_ingest_latency_seconds_bucket[5m])) > 1`
**Severity:** SEV-2
**Owner:** Platform On-Call
**Automation:** Auto (HPA)

**Diagnosis:**
1. Check API pod CPU/memory: `kubectl top pods -l app=sentinel-api`
2. Check Kafka produce latency: `sentinel_kafka_produce_latency_seconds`
3. Check DB query latency: `sentinel_db_query_latency_seconds`
4. Check outbox pending: `sentinel_outbox_pending_gauge`

**Mitigation:**
- [ ] Auto: HPA scales API pods (configured at CPU>70%)
- [ ] If Kafka latency high: Check broker disk/network; consider partition rebalance
- [ ] If DB latency high: Check for long-running queries; `pg_stat_statements`
- [ ] If outbox growing: Check Kafka consumer lag (RB-003)
- [ ] Verify: P99 latency < 500ms

**Escalation:** 15 min → Platform Lead

---

### RB-003: KafkaConsumerLagHigh
**Trigger:** `sentinel_kafka_consumer_lag > 10000` for 10min
**Severity:** SEV-2
**Owner:** Platform On-Call
**Automation:** Auto (HPA)

**Diagnosis:**
1. Identify lagging consumer group: `kafka-consumer-groups.sh --bootstrap-server $KAFKA --describe`
2. Check consumer pod health: `kubectl get pods -l app=sentinel-consumer`
3. Check processing errors: `sentinel_consumer_errors_total`
4. Check topic partition distribution

**Mitigation:**
- [ ] Auto: HPA scales consumer pods (lag-based)
- [ ] If poison pill: Check DLQ (`kafka_dlq` topic); fix schema/data issue
- [ ] If processing slow: Profile consumer; check DB/index performance
- [ ] If partition skew: Rebalance partitions (requires maintenance window)
- [ ] Verify: Lag < 1000 for all partitions

**Escalation:** 15 min → Platform Lead

---

### RB-004: DetectionLagHigh
**Trigger:** `sentinel_detection_latency_seconds > 60` (event-to-finding)
**Severity:** SEV-2
**Owner:** Detection On-Call
**Automation:** Semi-auto

**Diagnosis:**
1. Check detection consumer lag (RB-003)
2. Check rule evaluation time: `sentinel_detection_latency_seconds` by rule
3. Check rule count: `SELECT count(*) FROM detection_rules WHERE enabled=true`
4. Check for rule changes: Recent deployments affecting detection

**Mitigation:**
- [ ] If specific rule slow: Disable rule temporarily; investigate complexity
- [ ] If consumer lag: See RB-003
- [ ] If rule count high: Consider rule optimization; partitioning
- [ ] Verify: Event-to-finding < 30s P99

**Escalation:** 15 min → Detection Lead

---

### RB-005: AlertDeliveryFailing
**Trigger:** `rate(sentinel_alert_delivery_failures_total[5m]) / rate(sentinel_alerts_created_total[5m]) > 0.1`
**Severity:** SEV-1
**Owner:** Alerting On-Call
**Automation:** Auto (failover)

**Diagnosis:**
1. Check failing channel: `sentinel_alert_delivery_failures_total` by channel
2. Check channel provider status (PagerDuty, Slack, Email, Webhook)
3. Check alert queue depth: `sentinel_alert_queue_depth`
4. Check notification service health

**Mitigation:**
- [ ] Auto: Failover to secondary channel per alert policy
- [ ] If PagerDuty down: Route to Slack + Email
- [ ] If all channels down: Queue alerts; page on-call directly
- [ ] Verify: Delivery failure rate < 1%

**Escalation:** 5 min → Alerting Lead; 15 min → Engineering Manager

---

### RB-006: DatabaseUnavailable
**Trigger:** `sentinel_db_connections_active > 0.9 * max_connections` OR `pg_isready` fails
**Severity:** SEV-1
**Owner:** Platform On-Call
**Automation:** Manual (failover)

**Diagnosis:**
1. Check primary DB health: `pg_isready -h $PGHOST`
2. Check connection pool: `sentinel_db_connections_active` by pool
3. Check replication lag: `SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) FROM pg_stat_replication`
4. Check for long transactions: `SELECT * FROM pg_stat_activity WHERE state='active' AND now()-query_start > interval '5 min'`

**Mitigation:**
- [ ] If connection leak: Identify leaky service; restart pods
- [ ] If primary down: Promote synchronous replica (manual failover)
- [ ] If replica lag high: Pause writes; wait for catchup
- [ ] Verify: `pg_isready` returns accepting connections; app health checks pass

**Escalation:** Immediate → Platform Lead + DBA

---

### RB-007: SearchUnavailable
**Trigger:** `rate(opensearch_query_errors_total[5m]) / rate(opensearch_queries_total[5m]) > 0.05`
**Severity:** SEV-3
**Owner:** Platform On-Call
**Automation:** Auto (fallback)

**Diagnosis:**
1. Check OpenSearch cluster health: `GET /_cluster/health`
2. Check JVM heap: `GET /_nodes/stats/jvm`
3. Check disk usage: `GET /_cat/allocation?v`
4. Check query latency: `sentinel_search_latency_seconds`

**Mitigation:**
- [ ] Auto: Feature flag `search_enabled=false`; API falls back to PostgreSQL queries
- [ ] If heap high: Trigger heap dump; restart OpenSearch nodes
- [ ] If disk high: Delete old indices per retention policy; expand storage
- [ ] Verify: Search queries return results (via OpenSearch or DB fallback)

**Escalation:** 30 min → Platform Lead

---

### RB-008: AIProviderUnavailable
**Trigger:** `rate(sentinel_ai_investigations_total{status="failed"}[5m]) / rate(sentinel_ai_investigations_total[5m]) > 0.5`
**Severity:** SEV-3
**Owner:** AI On-Call
**Automation:** Auto (disable + notify)

**Diagnosis:**
1. Check AI provider status page / API health endpoint
2. Check token quota: `sentinel_ai_tokens_total` vs tenant quota
3. Check gateway errors: `sentinel_ai_investigations_total` by error type
4. Check circuit breaker state

**Mitigation:**
- [ ] Auto: Feature flag `ai_investigation_enabled=false` per tenant
- [ ] Notify affected tenants: "AI investigations temporarily unavailable; manual analysis available"
- [ ] If quota exceeded: Alert tenant admin; offer quota increase
- [ ] Verify: AI gateway returns 503 with clear message; manual path works

**Escalation:** 30 min → AI Lead

---

### RB-009: DiskSpaceCritical
**Trigger:** `node_filesystem_avail_bytes / node_filesystem_size_bytes < 0.15` on any node
**Severity:** SEV-2
**Owner:** Platform On-Call
**Automation:** Auto (cleanup + expand)

**Diagnosis:**
1. Identify full filesystem: `df -h` on affected node
2. Check largest directories: `du -h /var/lib/... | sort -hr | head`
3. Check log retention: `sentinel_log_retention_days`
4. Check backup accumulation

**Mitigation:**
- [ ] Auto: Clean rotated logs > retention; delete completed job pods
- [ ] Auto: Expand PVC if using cloud storage (CSI driver)
- [ ] Manual: Archive old data to object store; truncate oversized tables
- [ ] Verify: Disk usage < 70%

**Escalation:** 15 min → Platform Lead

---

### RB-010: CertificateExpiring
**Trigger:** `cert_expiry_days < 30` for any TLS certificate
**Severity:** SEV-4
**Owner:** Platform On-Call
**Automation:** Auto (cert-manager)

**Diagnosis:**
1. Check cert-manager status: `kubectl get certificates -A`
2. Check Let's Encrypt rate limits / ACME challenges
3. Check DNS propagation for validation

**Mitigation:**
- [ ] Auto: cert-manager renews 30 days before expiry
- [ ] If renewal failed: Check ACME challenge; verify DNS; check rate limits
- [ ] Manual: Force renewal `kubectl delete certificate <name>` (triggers recreation)
- [ ] Verify: New certificate issued; `notAfter` > 60 days

**Escalation:** 24h → Platform Lead

---

## Runbook Automation Roadmap

| Phase | Automation Target |
|-------|-------------------|
| **M2** | RB-002, RB-003, RB-009, RB-010 (Auto via HPA/cert-manager) |
| **M3** | RB-005, RB-007 (Auto failover/fallback) |
| **M4** | RB-008 (Auto AI disable) |
| **M5** | RB-001, RB-004 (Semi-auto diagnosis scripts) |
| **M6** | RB-006 (Automated DB failover via Patroni/operator) |

---

## Runbook Testing Requirements

| Test | Frequency | Method |
|------|-----------|--------|
| **Tabletop Exercise** | Monthly | On-call team walks through 2 runbooks |
| **Automated Drill** | Weekly | CI triggers runbook automation in staging |
| **Chaos Experiment** | Monthly | Chaos Mesh triggers alert; verify runbook executes |
| **Post-Incident Review** | Per incident | Update runbook within 48h of resolution |