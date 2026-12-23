WITH hits AS (
  SELECT timestamp AS seen_at,
    IFNULL(proto_payload.audit_log.authentication_info.principal_email, '') AS cloud_principal
  FROM LOG_VIEW
  WHERE log_id IN ('cloudaudit.googleapis.com/activity', 'cloudaudit.googleapis.com/data_access')
    AND ENDS_WITH(LOWER(IFNULL(proto_payload.audit_log.method_name, '')), '.accesssecretversion')
),
looked_back AS (
  SELECT cloud_principal, seen_at,
    LAG(seen_at, 14) OVER (PARTITION BY cloud_principal ORDER BY seen_at) AS window_start
  FROM hits
  WHERE cloud_principal != ''
)
SELECT cloud_principal, MIN(window_start) AS first_seen, MAX(seen_at) AS last_seen
FROM looked_back
WHERE TIMESTAMP_DIFF(seen_at, window_start, MICROSECOND) <= 300000000
GROUP BY cloud_principal
