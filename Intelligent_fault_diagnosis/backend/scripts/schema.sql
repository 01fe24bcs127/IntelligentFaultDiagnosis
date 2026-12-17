-- ==============================================================================
-- DATABASE SCHEMA: Intelligent Fault Diagnosis in Wired Networks
-- Engine E1: Protocol Data Management Engine
-- Target Database: MySQL (InnoDB Storage Engine)
-- Character Set: utf8
-- ==============================================================================

CREATE DATABASE IF NOT EXISTS fault_diagnosis_db DEFAULT CHARACTER SET utf8 COLLATE utf8_general_ci;
USE fault_diagnosis_db;

-- ------------------------------------------------------------------------------
-- 1. USER
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    user_id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 2. CAPTURE_FILE
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS capture_files (
    file_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    file_format VARCHAR(20) NOT NULL,
    file_size BIGINT NOT NULL,
    upload_time DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    processing_status VARCHAR(30) NOT NULL DEFAULT 'PENDING',
    CONSTRAINT fk_capture_files_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 3. PROTOCOL
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS protocols (
    protocol_id INT AUTO_INCREMENT PRIMARY KEY,
    protocol_name VARCHAR(30) NOT NULL UNIQUE,
    description TEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 4. LOG_RECORD
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS log_records (
    log_id INT AUTO_INCREMENT PRIMARY KEY,
    file_id INT NOT NULL,
    protocol_id INT NOT NULL,
    timestamp DATETIME NOT NULL,
    event_type VARCHAR(50),
    raw_record TEXT,
    CONSTRAINT fk_log_records_file FOREIGN KEY (file_id) REFERENCES capture_files(file_id) ON DELETE CASCADE,
    CONSTRAINT fk_log_records_protocol FOREIGN KEY (protocol_id) REFERENCES protocols(protocol_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 5. CONNECTION_DETAIL (1:0..1 with LOG_RECORD)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS connection_details (
    detail_id INT AUTO_INCREMENT PRIMARY KEY,
    log_id INT NOT NULL UNIQUE,
    source_ip VARCHAR(45) NOT NULL,
    source_port INT NOT NULL,
    destination_ip VARCHAR(45) NOT NULL,
    destination_port INT NOT NULL,
    transport_protocol VARCHAR(10) NOT NULL,
    CONSTRAINT fk_conn_details_log FOREIGN KEY (log_id) REFERENCES log_records(log_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 6. PERFORMANCE_METRIC (Per-log or per-file metrics)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS performance_metrics (
    metric_id INT AUTO_INCREMENT PRIMARY KEY,
    log_id INT NULL,
    file_id INT NULL,
    metric_name VARCHAR(100) NOT NULL,
    metric_value DOUBLE NOT NULL,
    metric_unit VARCHAR(20),
    calculated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_metrics_log FOREIGN KEY (log_id) REFERENCES log_records(log_id) ON DELETE CASCADE,
    CONSTRAINT fk_metrics_file FOREIGN KEY (file_id) REFERENCES capture_files(file_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 7. DHCP_DETAIL (1:0..1 with LOG_RECORD)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dhcp_details (
    detail_id INT AUTO_INCREMENT PRIMARY KEY,
    log_id INT NOT NULL UNIQUE,
    transaction_id VARCHAR(50),
    message_type VARCHAR(30),
    client_mac VARCHAR(30),
    client_addr VARCHAR(45),
    requested_ip VARCHAR(45),
    assigned_ip VARCHAR(45),
    assigned_addr VARCHAR(45),
    server_addr VARCHAR(45),
    lease_time INT,
    CONSTRAINT fk_dhcp_details_log FOREIGN KEY (log_id) REFERENCES log_records(log_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 8. DNS_DETAIL (1:0..1 with LOG_RECORD)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dns_details (
    detail_id INT AUTO_INCREMENT PRIMARY KEY,
    log_id INT NOT NULL UNIQUE,
    transaction_id VARCHAR(50),
    query_name VARCHAR(255),
    response_code VARCHAR(30),
    answer_count INT DEFAULT 0,
    is_response TINYINT(1) DEFAULT 0,
    recursion_requested TINYINT(1) DEFAULT 0,
    CONSTRAINT fk_dns_details_log FOREIGN KEY (log_id) REFERENCES log_records(log_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 9. DNSSEC_DETAIL (1:0..1 with LOG_RECORD)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dnssec_details (
    detail_id INT AUTO_INCREMENT PRIMARY KEY,
    log_id INT NOT NULL UNIQUE,
    query_name VARCHAR(255),
    record_type VARCHAR(30),
    key_tag INT,
    CONSTRAINT fk_dnssec_details_log FOREIGN KEY (log_id) REFERENCES log_records(log_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 10. FTP_DETAIL (1:0..1 with LOG_RECORD)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ftp_details (
    detail_id INT AUTO_INCREMENT PRIMARY KEY,
    log_id INT NOT NULL UNIQUE,
    command VARCHAR(50),
    reply_code INT,
    username VARCHAR(100),
    file_name VARCHAR(255),
    transfer_mode VARCHAR(20),
    transfer_status VARCHAR(50),
    CONSTRAINT fk_ftp_details_log FOREIGN KEY (log_id) REFERENCES log_records(log_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 11. HTTP_DETAIL (1:0..1 with LOG_RECORD)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS http_details (
    detail_id INT AUTO_INCREMENT PRIMARY KEY,
    log_id INT NOT NULL UNIQUE,
    method VARCHAR(15),
    host VARCHAR(255),
    uri TEXT,
    status_code INT,
    user_agent VARCHAR(255),
    http_version VARCHAR(20),
    CONSTRAINT fk_http_details_log FOREIGN KEY (log_id) REFERENCES log_records(log_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 12. SMTP_DETAIL (1:0..1 with LOG_RECORD)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS smtp_details (
    detail_id INT AUTO_INCREMENT PRIMARY KEY,
    log_id INT NOT NULL UNIQUE,
    command VARCHAR(50),
    mail_from VARCHAR(255),
    rcpt_to VARCHAR(255),
    reply_code INT,
    reply_message TEXT,
    tls_status VARCHAR(30),
    CONSTRAINT fk_smtp_details_log FOREIGN KEY (log_id) REFERENCES log_records(log_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 13. SNMP_DETAIL (1:0..1 with LOG_RECORD)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS snmp_details (
    detail_id INT AUTO_INCREMENT PRIMARY KEY,
    log_id INT NOT NULL UNIQUE,
    version VARCHAR(20),
    message_type VARCHAR(50),
    request_id BIGINT,
    error_status VARCHAR(50),
    error_index INT,
    variable_binding_count INT,
    CONSTRAINT fk_snmp_details_log FOREIGN KEY (log_id) REFERENCES log_records(log_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 14. FAULT_RULE
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fault_rules (
    rule_id INT AUTO_INCREMENT PRIMARY KEY,
    protocol_id INT NOT NULL,
    alert_name VARCHAR(100) NOT NULL,
    priority VARCHAR(20) NOT NULL,
    trigger_condition TEXT NOT NULL,
    indication TEXT,
    CONSTRAINT fk_fault_rules_protocol FOREIGN KEY (protocol_id) REFERENCES protocols(protocol_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 15. FAULT_DIAGNOSIS
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fault_diagnoses (
    diagnosis_id INT AUTO_INCREMENT PRIMARY KEY,
    rule_id INT NOT NULL,
    fault_category VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    diagnosis_reason TEXT,
    diagnosis_time DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status VARCHAR(30) NOT NULL DEFAULT 'DETECTED',
    CONSTRAINT fk_fault_diag_rule FOREIGN KEY (rule_id) REFERENCES fault_rules(rule_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ------------------------------------------------------------------------------
-- 16. DIAGNOSIS_EVIDENCE
-- Note: log_id is intentionally maintained without an explicit foreign key
-- constraint to match the approved ER diagram specification.
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS diagnosis_evidences (
    evidence_id INT AUTO_INCREMENT PRIMARY KEY,
    diagnosis_id INT NOT NULL,
    log_id INT NULL,
    evidence_type VARCHAR(50) NOT NULL,
    evidence_details TEXT,
    CONSTRAINT fk_diag_evidence_diagnosis FOREIGN KEY (diagnosis_id) REFERENCES fault_diagnoses(diagnosis_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- ==============================================================================
-- INDEX CREATION FOR FREQUENTLY SEARCHED ATTRIBUTES
-- ==============================================================================
CREATE INDEX idx_capture_files_user_id ON capture_files(user_id);
CREATE INDEX idx_log_records_file_id ON log_records(file_id);
CREATE INDEX idx_log_records_protocol_id ON log_records(protocol_id);
CREATE INDEX idx_log_records_timestamp ON log_records(timestamp);
CREATE INDEX idx_conn_details_source_ip ON connection_details(source_ip);
CREATE INDEX idx_conn_details_dest_ip ON connection_details(destination_ip);
CREATE INDEX idx_fault_rules_protocol_id ON fault_rules(protocol_id);
CREATE INDEX idx_fault_diagnoses_rule_id ON fault_diagnoses(rule_id);
CREATE INDEX idx_diag_evidence_diagnosis_id ON diagnosis_evidences(diagnosis_id);
