# Disaster Recovery Runbook — Endpoint Security Platform

## RTO / RPO Targets
- **RTO (Recovery Time Objective):** < 4 hours
- **RPO (Recovery Point Objective):** < 1 hour

## Architecture
- Primary region: us-east-1
- DR region: us-west-2
- PostgreSQL: cross-region read replica (async, < 1s lag typical)
- S3 audit anchors: cross-region replication (COMPLIANCE mode)
- KMS: multi-region key

## Failover Procedure

### 1. Detect (< 5 min)
- CloudWatch alarm: RDS primary unhealthy / region outage
- PagerDuty alert to on-call

### 2. Promote DR Database (< 15 min)
```bash
aws rds promote-read-replica \
  --db-instance-identifier endpoint-security-dr \
  --region us-west-2
```

### 3. Redirect Traffic (< 30 min)
- Update Route53 failover record to DR region
- Update Envoy gateway upstream to DR control-plane
- Devices reconnect automatically (jittered backoff)

### 4. Verify (< 1 hour)
- Run integration tests against DR endpoint
- Verify RLS isolation (make rls-fuzz)
- Confirm audit anchors accessible in DR S3

### 5. Resume Operations (< 4 hours total)
- All devices re-enroll if certs expired during outage
- Policy push resumes via persistent streams
- Audit continuity verified via Merkle anchors

## Failback
- Once primary recovers, reverse replication
- Schedule maintenance window for traffic switchback
- Verify data consistency (Merkle root comparison)

## Air-Gapped Deployment
- All container images pre-loaded to local registry
- No external DNS/NTP calls (local chrony + CoreDNS)
- Customer HSM via PKCS#11 (no cloud KMS dependency)
- Offline CRL bundle updated via USB/secure transfer
- Helm chart: `--set airGap.enabled=true --set airGap.imageRegistry=registry.internal:5000`
