WITH calls AS (
  SELECT
    timestamp AS seen_at,
    proto_payload.audit_log.authentication_info.principal_email AS principal,
    IFNULL(proto_payload.audit_log.request_metadata.caller_ip, '') AS caller_ip,
    proto_payload.audit_log.method_name AS method,
    proto_payload.audit_log.service_name AS service
  FROM LOG_VIEW
  WHERE log_id IN ('cloudaudit.googleapis.com/activity', 'cloudaudit.googleapis.com/data_access')
    AND proto_payload.audit_log.authentication_info.principal_email != ''
),
gaps AS (
  SELECT principal, caller_ip, method, service,
    TIMESTAMP_DIFF(
      seen_at,
      LAG(seen_at) OVER (PARTITION BY principal, caller_ip ORDER BY seen_at),
      MILLISECOND
    ) AS gap_ms
  FROM calls
)
SELECT principal, caller_ip,
  COUNT(*) AS calls,
  COUNT(DISTINCT method) AS methods,
  COUNT(DISTINCT service) AS services,
  COUNTIF(gap_ms <= 1500) AS burst_gaps,
  COUNTIF(gap_ms BETWEEN 3000 AND 90000) AS think_gaps
FROM gaps
GROUP BY principal, caller_ip
HAVING calls >= 20
  AND methods >= 10
  AND services >= 3
  AND think_gaps >= 5
  AND SAFE_DIVIDE(burst_gaps + think_gaps, COUNT(gap_ms)) >= 0.8
