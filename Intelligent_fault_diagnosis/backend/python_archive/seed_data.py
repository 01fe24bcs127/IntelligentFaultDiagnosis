"""
Data Seeding Script
Populates the database with:
1. The 7 core supported protocols (HTTP, FTP, DNS, DNSSEC, DHCP, SMTP, SNMP)
2. Predefined fault rules (marked as sample/example data)
3. Initial sample user, capture file, log records, and diagnostic records for end-to-end verification
"""
import sys
import os
import datetime

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from config.database import get_db_session, logger
from models import (
    User,
    CaptureFile,
    Protocol,
    LogRecord,
    ConnectionDetail,
    PerformanceMetric,
    DhcpDetail,
    DnsDetail,
    DnssecDetail,
    FtpDetail,
    HttpDetail,
    SmtpDetail,
    SnmpDetail,
    FaultRule,
    FaultDiagnosis,
    DiagnosisEvidence
)

SUPPORTED_PROTOCOLS = [
    {"name": "HTTP", "description": "Hypertext Transfer Protocol - Web application and REST communication"},
    {"name": "FTP", "description": "File Transfer Protocol - File transmission and command session management"},
    {"name": "DNS", "description": "Domain Name System - Hostname to IP address translation"},
    {"name": "DNSSEC", "description": "Domain Name System Security Extensions - Authenticated DNS responses with cryptographic signatures"},
    {"name": "DHCP", "description": "Dynamic Host Configuration Protocol - Dynamic IP address leasing and network parameter configuration"},
    {"name": "SMTP", "description": "Simple Mail Transfer Protocol - Mail delivery and relay transmission"},
    {"name": "SNMP", "description": "Simple Network Management Protocol - Network device health, MIB telemetry, and traps"},
]

SAMPLE_FAULT_RULES = [
    {
        "protocol": "DNS",
        "alert_name": "DNS Resolution Failure (NXDOMAIN / SERVFAIL)",
        "priority": "HIGH",
        "trigger_condition": "response_code IN ('NXDOMAIN', 'SERVFAIL') OR (is_response = 1 AND answer_count = 0)",
        "indication": "Authoritative nameserver unreachable, domain configuration fault, or DNS spoofing attempt"
    },
    {
        "protocol": "HTTP",
        "alert_name": "HTTP Server Error Burst (5xx Series)",
        "priority": "HIGH",
        "trigger_condition": "status_code >= 500 AND status_code < 600",
        "indication": "Application gateway timeout, upstream server crash, or bad gateway (502/504)"
    },
    {
        "protocol": "DHCP",
        "alert_name": "DHCP Scope Exhaustion / NAK",
        "priority": "CRITICAL",
        "trigger_condition": "message_type = 'NAK' OR (message_type = 'DISCOVER' AND assigned_ip IS NULL)",
        "indication": "DHCP address pool exhausted or subnet mismatch preventing lease assignment"
    },
    {
        "protocol": "FTP",
        "alert_name": "FTP Repeated Authentication Failure",
        "priority": "MEDIUM",
        "trigger_condition": "reply_code = 530",
        "indication": "Invalid login credentials or brute-force unauthorized access attempt"
    },
    {
        "protocol": "SMTP",
        "alert_name": "SMTP Mail Relay Rejected",
        "priority": "MEDIUM",
        "trigger_condition": "reply_code >= 550",
        "indication": "Relay access denied, sender blocked by SPF/RBL, or recipient mailbox unavailable"
    },
    {
        "protocol": "SNMP",
        "alert_name": "SNMP Agent Error Response",
        "priority": "HIGH",
        "trigger_condition": "error_status != 'noError' AND error_status != '0'",
        "indication": "Managed device SNMP agent returned noSuchName, badValue, or genErr on OID polling"
    },
    {
        "protocol": "DNSSEC",
        "alert_name": "DNSSEC Validation Failure",
        "priority": "HIGH",
        "trigger_condition": "record_type = 'RRSIG' AND key_tag IS NULL",
        "indication": "Bogus DNSSEC signature, missing trust anchor, or potential cache poisoning"
    }
]

def seed_protocols(session) -> dict:
    """Seeds the 7 supported protocols if not already present. Returns a dict mapping protocol_name -> Protocol model."""
    protocol_map = {}
    for p_data in SUPPORTED_PROTOCOLS:
        proto = session.query(Protocol).filter_by(protocol_name=p_data["name"]).first()
        if not proto:
            proto = Protocol(protocol_name=p_data["name"], description=p_data["description"])
            session.add(proto)
            session.flush()
            logger.info(f"Seeded protocol: {proto.protocol_name} (ID: {proto.protocol_id})")
        else:
            logger.info(f"Protocol already exists: {proto.protocol_name} (ID: {proto.protocol_id})")
        protocol_map[proto.protocol_name] = proto
    return protocol_map

def seed_fault_rules(session, protocol_map: dict):
    """Seeds sample fault rules for each supported protocol."""
    for r_data in SAMPLE_FAULT_RULES:
        proto = protocol_map.get(r_data["protocol"])
        if not proto:
            continue
        existing_rule = session.query(FaultRule).filter_by(
            protocol_id=proto.protocol_id,
            alert_name=r_data["alert_name"]
        ).first()
        if not existing_rule:
            rule = FaultRule(
                protocol_id=proto.protocol_id,
                alert_name=r_data["alert_name"],
                priority=r_data["priority"],
                trigger_condition=r_data["trigger_condition"],
                indication=r_data["indication"]
            )
            session.add(rule)
            session.flush()
            logger.info(f"Seeded sample fault rule: '{rule.alert_name}' for protocol {proto.protocol_name}")
        else:
            logger.info(f"Fault rule already exists: '{existing_rule.alert_name}'")

def seed_sample_records(session, protocol_map: dict):
    """Seeds an initial user, capture file, protocol logs, metrics, diagnosis, and evidence for testing."""
    # 1. User
    user = session.query(User).filter_by(username="network_admin").first()
    if not user:
        user = User(username="network_admin", email="admin@wirednet.local")
        user.set_password("AdminSecurePassword123!")
        session.add(user)
        session.flush()
        logger.info(f"Seeded sample user: {user.username}")

    # 2. Capture File
    cap = session.query(CaptureFile).filter_by(file_name="core_switch_capture.pcap").first()
    if not cap:
        cap = CaptureFile(
            user_id=user.user_id,
            file_name="core_switch_capture.pcap",
            file_format="pcap",
            file_size=2048576,
            processing_status="PROCESSED"
        )
        session.add(cap)
        session.flush()
        logger.info(f"Seeded sample capture file: {cap.file_name}")

    # 3. HTTP Log Record & Details
    http_proto = protocol_map.get("HTTP")
    if http_proto:
        log_http = LogRecord(
            file_id=cap.file_id,
            protocol_id=http_proto.protocol_id,
            timestamp=datetime.datetime.utcnow(),
            event_type="HTTP_RESPONSE",
            raw_record="GET /api/v1/status HTTP/1.1 502 Bad Gateway"
        )
        session.add(log_http)
        session.flush()

        conn_http = ConnectionDetail(
            log_id=log_http.log_id,
            source_ip="192.168.1.100",
            source_port=54321,
            destination_ip="10.0.0.1",
            destination_port=80,
            transport_protocol="TCP"
        )
        session.add(conn_http)

        detail_http = HttpDetail(
            log_id=log_http.log_id,
            method="GET",
            host="gateway.wirednet.local",
            uri="/api/v1/status",
            status_code=502,
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            http_version="HTTP/1.1"
        )
        session.add(detail_http)

        metric_http = PerformanceMetric(
            log_id=log_http.log_id,
            file_id=cap.file_id,
            metric_name="http_response_time",
            metric_value=2350.5,
            metric_unit="ms"
        )
        session.add(metric_http)

        # 4. Fault Diagnosis & Evidence for HTTP error
        http_rule = session.query(FaultRule).filter_by(protocol_id=http_proto.protocol_id).first()
        if http_rule:
            diag = FaultDiagnosis(
                rule_id=http_rule.rule_id,
                fault_category="HTTP_GATEWAY_FAILURE",
                severity="HIGH",
                diagnosis_reason="HTTP 502 Bad Gateway response encountered from 10.0.0.1",
                status="ACTIVE"
            )
            session.add(diag)
            session.flush()

            evidence = DiagnosisEvidence(
                diagnosis_id=diag.diagnosis_id,
                log_id=log_http.log_id,
                evidence_type="HTTP_STATUS_CODE",
                evidence_details="Server returned status code 502 with latency 2350.5ms exceeding 2000ms threshold."
            )
            session.add(evidence)

    logger.info("Sample records seeded successfully.")

def run_seed():
    """Main seed execution wrapper."""
    with get_db_session() as session:
        protocol_map = seed_protocols(session)
        seed_fault_rules(session, protocol_map)
        seed_sample_records(session, protocol_map)
        logger.info("All seed operations completed successfully.")

if __name__ == "__main__":
    run_seed()
