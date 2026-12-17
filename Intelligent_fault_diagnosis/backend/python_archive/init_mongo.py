"""
MongoDB Initialization Script
Sets up all 16 collections, applies schema indexes, and ensures compatibility with MongoDB Compass.
"""
import sys
import os
import pymongo
from pymongo import ASCENDING, DESCENDING

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from config.mongo_db import get_mongo_db, test_mongo_connection, logger

COLLECTIONS = [
    "users",
    "capture_files",
    "protocols",
    "log_records",
    "connection_details",
    "performance_metrics",
    "dhcp_details",
    "dns_details",
    "dnssec_details",
    "ftp_details",
    "http_details",
    "smtp_details",
    "snmp_details",
    "fault_rules",
    "fault_diagnoses",
    "diagnosis_evidences",
]

def init_mongo_collections_and_indexes(drop_existing: bool = False):
    """
    Creates all 16 collections in fault_diagnosis_db and configures required indexes.
    """
    status = test_mongo_connection()
    if not status.get("success"):
        raise ConnectionError(f"Cannot connect to MongoDB: {status.get('message')}")

    db = get_mongo_db()

    if drop_existing:
        logger.info("Dropping existing collections to reset state...")
        for col_name in db.list_collection_names():
            if not col_name.startswith("system."):
                db.drop_collection(col_name)

    existing = db.list_collection_names()
    for col in COLLECTIONS:
        if col not in existing:
            db.create_collection(col)
            logger.info(f"Created collection: {col}")

    logger.info("Creating indexes across all 16 collections...")

    # 1. USERS
    db.users.create_index([("user_id", ASCENDING)], unique=True, name="idx_users_user_id")
    db.users.create_index([("username", ASCENDING)], unique=True, name="idx_users_username")
    db.users.create_index([("email", ASCENDING)], unique=True, name="idx_users_email")

    # 2. CAPTURE_FILE
    db.capture_files.create_index([("file_id", ASCENDING)], unique=True, name="idx_capture_files_file_id")
    db.capture_files.create_index([("user_id", ASCENDING)], name="idx_capture_files_user_id")
    db.capture_files.create_index([("upload_time", DESCENDING)], name="idx_capture_files_upload_time")

    # 3. PROTOCOL
    db.protocols.create_index([("protocol_id", ASCENDING)], unique=True, name="idx_protocols_protocol_id")
    db.protocols.create_index([("protocol_name", ASCENDING)], unique=True, name="idx_protocols_protocol_name")

    # 4. LOG_RECORD
    db.log_records.create_index([("log_id", ASCENDING)], unique=True, name="idx_log_records_log_id")
    db.log_records.create_index([("file_id", ASCENDING)], name="idx_log_records_file_id")
    db.log_records.create_index([("protocol_id", ASCENDING)], name="idx_log_records_protocol_id")
    db.log_records.create_index([("timestamp", DESCENDING)], name="idx_log_records_timestamp")

    # 5. CONNECTION_DETAIL (1:0..1 enforced via unique index on log_id)
    db.connection_details.create_index([("detail_id", ASCENDING)], unique=True, name="idx_conn_details_detail_id")
    db.connection_details.create_index([("log_id", ASCENDING)], unique=True, name="idx_conn_details_log_id_unique")
    db.connection_details.create_index([("source_ip", ASCENDING)], name="idx_conn_details_source_ip")
    db.connection_details.create_index([("destination_ip", ASCENDING)], name="idx_conn_details_dest_ip")

    # 6. PERFORMANCE_METRIC
    db.performance_metrics.create_index([("metric_id", ASCENDING)], unique=True, name="idx_metrics_metric_id")
    db.performance_metrics.create_index([("log_id", ASCENDING)], name="idx_metrics_log_id")
    db.performance_metrics.create_index([("file_id", ASCENDING)], name="idx_metrics_file_id")
    db.performance_metrics.create_index([("metric_name", ASCENDING)], name="idx_metrics_name")

    # 7-13. PROTOCOL DETAILS (1:0..1 enforced via unique index on log_id)
    for col_name in [
        "dhcp_details", "dns_details", "dnssec_details",
        "ftp_details", "http_details", "smtp_details", "snmp_details"
    ]:
        db[col_name].create_index([("detail_id", ASCENDING)], unique=True, name=f"idx_{col_name}_detail_id")
        db[col_name].create_index([("log_id", ASCENDING)], unique=True, name=f"idx_{col_name}_log_id_unique")

    # 14. FAULT_RULE
    db.fault_rules.create_index([("rule_id", ASCENDING)], unique=True, name="idx_fault_rules_rule_id")
    db.fault_rules.create_index([("protocol_id", ASCENDING)], name="idx_fault_rules_protocol_id")
    db.fault_rules.create_index([("priority", ASCENDING)], name="idx_fault_rules_priority")

    # 15. FAULT_DIAGNOSIS
    db.fault_diagnoses.create_index([("diagnosis_id", ASCENDING)], unique=True, name="idx_fault_diagnoses_diag_id")
    db.fault_diagnoses.create_index([("rule_id", ASCENDING)], name="idx_fault_diagnoses_rule_id")
    db.fault_diagnoses.create_index([("severity", ASCENDING)], name="idx_fault_diagnoses_severity")
    db.fault_diagnoses.create_index([("status", ASCENDING)], name="idx_fault_diagnoses_status")
    db.fault_diagnoses.create_index([("diagnosis_time", DESCENDING)], name="idx_fault_diagnoses_time")

    # 16. DIAGNOSIS_EVIDENCE (log_id kept as attribute, no strict constraint)
    db.diagnosis_evidences.create_index([("evidence_id", ASCENDING)], unique=True, name="idx_diag_evidence_id")
    db.diagnosis_evidences.create_index([("diagnosis_id", ASCENDING)], name="idx_diag_evidence_diagnosis_id")

    # Print summary
    cols = db.list_collection_names()
    logger.info(f"MongoDB database '{db.name}' initialized with {len(cols)} collections.")
    return cols

if __name__ == "__main__":
    init_mongo_collections_and_indexes(drop_existing=False)
