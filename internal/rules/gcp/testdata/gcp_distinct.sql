WITH hits AS (
  SELECT timestamp AS seen_at,
    IFNULL(proto_payload.audit_log.authentication_info.principal_email, '') AS cloud_principal,
    IFNULL(proto_payload.audit_log.request_metadata.caller_ip, '') AS cloud_source_ip,
    IFNULL(proto_payload.audit_log.method_name, '') AS counted
  FROM LOG_VIEW
  WHERE log_id IN ('cloudaudit.googleapis.com/activity', 'cloudaudit.googleapis.com/data_access')
    AND IFNULL(proto_payload.audit_log.status.code, 0) IN (7)
    AND NOT (STRPOS(LOWER(IFNULL(proto_payload.audit_log.request_metadata.caller_supplied_user_agent, '')), 'it\'s fine') > 0)
),
spans AS (
  SELECT cloud_principal, cloud_source_ip, seen_at,
    LEAD(seen_at) OVER (PARTITION BY cloud_principal, cloud_source_ip, counted ORDER BY seen_at) AS seen_again
  FROM hits
  WHERE cloud_principal != '' AND cloud_source_ip != '' AND counted != ''
),
edges AS (
  SELECT cloud_principal, cloud_source_ip, seen_at AS moment, 1 AS change FROM spans
  UNION ALL
  SELECT cloud_principal, cloud_source_ip,
    IF(seen_again <= TIMESTAMP_ADD(seen_at, INTERVAL 600000000 MICROSECOND), seen_again, TIMESTAMP_ADD(seen_at, INTERVAL 600000001 MICROSECOND)), -1
  FROM spans
),
counts AS (
  SELECT cloud_principal, cloud_source_ip, moment,
    SUM(change) OVER (PARTITION BY cloud_principal, cloud_source_ip ORDER BY moment, change ROWS UNBOUNDED PRECEDING) AS distinct_values
  FROM edges
)
SELECT cloud_principal, cloud_source_ip, MAX(distinct_values) AS distinct_values, MIN(moment) AS first_reached
FROM counts
WHERE distinct_values >= 8
GROUP BY cloud_principal, cloud_source_ip
