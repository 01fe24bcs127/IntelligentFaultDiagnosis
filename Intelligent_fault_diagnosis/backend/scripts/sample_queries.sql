-- ==============================================================================
-- SAMPLE SQL QUERIES: Intelligent Fault Diagnosis in Wired Networks
-- Engine E1: Protocol Data Management Engine
-- ==============================================================================

USE fault_diagnosis_db;

-- 1. Retrieve all supported protocols
SELECT protocol_id, protocol_name, description 
FROM protocols 
ORDER BY protocol_id;

-- 2. Retrieve capture files with uploading user details
SELECT 
    cf.file_id, 
    cf.file_name, 
    cf.file_format, 
    cf.file_size, 
    cf.processing_status, 
    u.username, 
    u.email
FROM capture_files cf
JOIN users u ON cf.user_id = u.user_id;

-- 3. Search and filter log records by protocol and IP address
SELECT 
    lr.log_id,
    lr.timestamp,
    p.protocol_name,
    lr.event_type,
    cd.source_ip,
    cd.source_port,
    cd.destination_ip,
    cd.destination_port,
    cd.transport_protocol,
    lr.raw_record
FROM log_records lr
JOIN protocols p ON lr.protocol_id = p.protocol_id
LEFT JOIN connection_details cd ON lr.log_id = cd.log_id
WHERE p.protocol_name = 'HTTP'
  AND (cd.source_ip = '192.168.1.100' OR cd.destination_ip = '10.0.0.1')
ORDER BY lr.timestamp DESC;

-- 4. Protocol-specific deep inspection: HTTP errors (status >= 400)
SELECT 
    lr.log_id,
    lr.timestamp,
    hd.method,
    hd.host,
    hd.uri,
    hd.status_code,
    hd.user_agent
FROM log_records lr
JOIN http_details hd ON lr.log_id = hd.log_id
WHERE hd.status_code >= 400;

-- 5. Retrieve active fault diagnoses with triggered rule and diagnosis evidence
SELECT 
    fd.diagnosis_id,
    fd.fault_category,
    fd.severity,
    fd.status,
    fr.alert_name,
    p.protocol_name,
    de.evidence_type,
    de.evidence_details,
    de.log_id AS referenced_log_id
FROM fault_diagnoses fd
JOIN fault_rules fr ON fd.rule_id = fr.rule_id
JOIN protocols p ON fr.protocol_id = p.protocol_id
LEFT JOIN diagnosis_evidences de ON fd.diagnosis_id = de.diagnosis_id
WHERE fd.status = 'ACTIVE';

-- 6. Performance metric analysis per protocol
SELECT 
    p.protocol_name,
    pm.metric_name,
    AVG(pm.metric_value) AS avg_value,
    MIN(pm.metric_value) AS min_value,
    MAX(pm.metric_value) AS max_value,
    pm.metric_unit,
    COUNT(pm.metric_id) AS sample_count
FROM performance_metrics pm
JOIN log_records lr ON pm.log_id = lr.log_id
JOIN protocols p ON lr.protocol_id = p.protocol_id
GROUP BY p.protocol_name, pm.metric_name, pm.metric_unit;

-- 7. Dashboard overview: Log volume breakdown per protocol
SELECT 
    p.protocol_name,
    COUNT(lr.log_id) AS total_records
FROM protocols p
LEFT JOIN log_records lr ON p.protocol_id = lr.protocol_id
GROUP BY p.protocol_name;

-- 8. Dashboard overview: Severity distribution of diagnosed faults
SELECT 
    severity,
    COUNT(diagnosis_id) AS incident_count
FROM fault_diagnoses
GROUP BY severity;
