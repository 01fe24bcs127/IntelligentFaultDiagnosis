"""
MongoDB Data Seeding Script
Populates fault_diagnosis_db in MongoDB with:
- The 7 supported protocols: HTTP, FTP, DNS, DNSSEC, DHCP, SMTP, SNMP
- Predefined sample fault rules
- Sample user, capture file, log records, connection details, protocol details, metrics, diagnosis, and evidence
"""
import sys
import os
import datetime
import hashlib

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from config.mongo_db import get_mongo_db, test_mongo_connection, logger
from scripts.init_mongo import init_mongo_collections_and_indexes
from crud.mongo_ops import (
    insert_capture_file,
    insert_complete_log_entry,
    insert_fault_rule,
    insert_complete_diagnosis
)

SUPPORTED_PROTOCOLS = [
    {"protocol_id": 1, "protocol_name": "HTTP", "description": "Hypertext Transfer Protocol - Web application and REST communication"},
    {"protocol_id": 2, "protocol_name": "FTP", "description": "File Transfer Protocol - File transmission and command session management"},
    {"protocol_id": 3, "protocol_name": "DNS", "description": "Domain Name System - Hostname to IP address translation"},
    {"protocol_id": 4, "protocol_name": "DNSSEC", "description": "Domain Name System Security Extensions - Authenticated DNS responses with cryptographic signatures"},
    {"protocol_id": 5, "protocol_name": "DHCP", "description": "Dynamic Host Configuration Protocol - Dynamic IP address leasing and network parameter configuration"},
    {"protocol_id": 6, "protocol_name": "SMTP", "description": "Simple Mail Transfer Protocol - Mail delivery and relay transmission"},
    {"protocol_id": 7, "protocol_name": "SNMP", "description": "Simple Network Management Protocol - Network device health, MIB telemetry, and traps"},
]

SAMPLE_FAULT_RULES = [
    {
        "protocol": "DNS",
        "alert_name": "DNS Resolution Failure (NXDOMAIN / SERVFAIL)",
        "priority": "HIGH",
        "trigger_condition": "response_code IN ('NXDOMAIN', 'SERVFAIL') OR (is_response = true AND answer_count = 0)",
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

def hash_password(password: str) -> str:
    """Hashes a password with salt."""
    salt = os.urandom(16).hex()
    pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), 100000).hex()
    return f"{salt}${pwd_hash}"

def seed_mongo():
    """Executes the MongoDB seed process."""
    # 1. Initialize collections and indexes
    init_mongo_collections_and_indexes(drop_existing=True)
    db = get_mongo_db()

    # 2. Seed Supported Protocols
    logger.info("Seeding supported protocols...")
    proto_map = {}
    for p in SUPPORTED_PROTOCOLS:
        db.protocols.update_one(
            {"protocol_name": p["protocol_name"]},
            {"$set": p},
            upsert=True
        )
        proto_map[p["protocol_name"]] = p["protocol_id"]
    logger.info("Protocols seeded.")

    # 3. Seed Sample Fault Rules
    logger.info("Seeding sample fault rules...")
    for idx, r in enumerate(SAMPLE_FAULT_RULES, start=1):
        proto_id = proto_map.get(r["protocol"])
        if proto_id:
            rule_doc = {
                "rule_id": idx,
                "protocol_id": proto_id,
                "alert_name": r["alert_name"],
                "priority": r["priority"],
                "trigger_condition": r["trigger_condition"],
                "indication": r["indication"]
            }
            db.fault_rules.update_one({"rule_id": idx}, {"$set": rule_doc}, upsert=True)
    db.counters.update_one({"_id": "rule_id"}, {"$set": {"seq": len(SAMPLE_FAULT_RULES)}}, upsert=True)
    logger.info("Fault rules seeded.")

    # 4. Seed User
    user_doc = {
        "user_id": 1,
        "username": "network_admin",
        "email": "admin@wirednet.local",
        "password_hash": hash_password("AdminSecurePassword123!"),
        "created_at": datetime.datetime.utcnow()
    }
    db.users.update_one({"user_id": 1}, {"$set": user_doc}, upsert=True)
    db.counters.update_one({"_id": "user_id"}, {"$set": {"seq": 1}}, upsert=True)
    logger.info("User 'network_admin' seeded.")

    # 5. Seed Capture File
    cap = insert_capture_file(
        db=db,
        user_id=1,
        file_name="core_switch_capture.pcap",
        file_format="pcap",
        file_size=2048576,
        processing_status="PROCESSED"
    )
    logger.info(f"Capture file seeded with ID: {cap['file_id']}")

    # 6. Seed HTTP Log & Error Event
    http_log = insert_complete_log_entry(
        db=db,
        file_id=cap["file_id"],
        protocol_name="HTTP",
        timestamp=datetime.datetime.utcnow(),
        event_type="HTTP_RESPONSE",
        raw_record="GET /api/v1/status HTTP/1.1 502 Bad Gateway",
        connection_data={
            "source_ip": "192.168.1.100",
            "source_port": 54321,
            "destination_ip": "10.0.0.1",
            "destination_port": 80,
            "transport_protocol": "TCP"
        },
        protocol_details={
            "method": "GET",
            "host": "gateway.wirednet.local",
            "uri": "/api/v1/status",
            "status_code": 502,
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "http_version": "HTTP/1.1"
        },
        metrics=[{"name": "http_response_time", "value": 2350.5, "unit": "ms"}]
    )

    # 7. Seed DNS Log Event
    dns_log = insert_complete_log_entry(
        db=db,
        file_id=cap["file_id"],
        protocol_name="DNS",
        timestamp=datetime.datetime.utcnow(),
        event_type="DNS_RESPONSE",
        raw_record="Standard query response 0x1234 NXDOMAIN",
        connection_data={
            "source_ip": "8.8.8.8",
            "source_port": 53,
            "destination_ip": "192.168.1.150",
            "destination_port": 53535,
            "transport_protocol": "UDP"
        },
        protocol_details={
            "transaction_id": "0x1234",
            "query_name": "malicious-host.xyz",
            "response_code": "NXDOMAIN",
            "answer_count": 0,
            "is_response": True,
            "recursion_requested": True
        },
        metrics=[{"name": "dns_resolution_time", "value": 45.2, "unit": "ms"}]
    )

    # 8. Seed Fault Diagnosis & Evidence for HTTP 502
    http_rule = db.fault_rules.find_one({"protocol_id": proto_map["HTTP"]})
    if http_rule:
        diag = insert_complete_diagnosis(
            db=db,
            rule_id=http_rule["rule_id"],
            fault_category="HTTP_GATEWAY_FAILURE",
            severity="HIGH",
            diagnosis_reason="HTTP 502 Bad Gateway encountered from 10.0.0.1 gateway",
            evidences=[{
                "type": "HTTP_STATUS_CODE",
                "details": "Gateway returned status 502; response latency 2350.5ms exceeded threshold.",
                "log_id": http_log["log_id"]
            }],
            status="ACTIVE"
        )
        logger.info(f"Diagnosis seeded with ID: {diag['diagnosis_id']}")

    # 9. Seed Fault Diagnosis & Evidence for DNS NXDOMAIN
    dns_rule = db.fault_rules.find_one({"protocol_id": proto_map["DNS"]})
    if dns_rule:
        diag_dns = insert_complete_diagnosis(
            db=db,
            rule_id=dns_rule["rule_id"],
            fault_category="DNS_NXDOMAIN_FAILURE",
            severity="HIGH",
            diagnosis_reason="Nameserver returned NXDOMAIN with 0 answers",
            evidences=[{
                "type": "DNS_RCODE",
                "details": "Response code NXDOMAIN received for query malicious-host.xyz",
                "log_id": dns_log["log_id"]
            }],
            status="ACTIVE"
        )
        logger.info(f"DNS Diagnosis seeded with ID: {diag_dns['diagnosis_id']}")

    logger.info("MongoDB seeding completed successfully! Open MongoDB Compass and connect to mongodb://127.0.0.1:27017")

if __name__ == "__main__":
    seed_mongo()
