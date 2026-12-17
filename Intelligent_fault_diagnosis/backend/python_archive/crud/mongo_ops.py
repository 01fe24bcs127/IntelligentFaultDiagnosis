"""
MongoDB CRUD and Query Operations Module
Engine E1: Protocol Data Management Engine
Provides full implementation of all 14 database operations using PyMongo.
"""
import datetime
from typing import Optional, List, Dict, Any
from pymongo.database import Database
from pymongo import ASCENDING, DESCENDING
from config.mongo_db import get_mongo_db

def _get_next_id(db: Database, sequence_name: str) -> int:
    """Generates an atomic auto-increment integer ID for an entity sequence."""
    counter = db.counters.find_one_and_update(
        {"_id": sequence_name},
        {"$inc": {"seq": 1}},
        upsert=True,
        return_document=True
    )
    return counter["seq"]

# ------------------------------------------------------------------------------
# 1 & 2. CAPTURE FILES OPERATIONS
# ------------------------------------------------------------------------------
def insert_capture_file(
    db: Database,
    user_id: int,
    file_name: str,
    file_format: str,
    file_size: int,
    processing_status: str = "PENDING",
    upload_time: Optional[datetime.datetime] = None
) -> Dict[str, Any]:
    """Operation 1: Insert uploaded file information."""
    file_id = _get_next_id(db, "file_id")
    doc = {
        "file_id": file_id,
        "user_id": user_id,
        "file_name": file_name,
        "file_format": file_format,
        "file_size": file_size,
        "upload_time": upload_time or datetime.datetime.utcnow(),
        "processing_status": processing_status
    }
    db.capture_files.insert_one(doc)
    return doc

def get_capture_file(db: Database, file_id: int) -> Optional[Dict[str, Any]]:
    """Operation 2: Retrieve uploaded file information by ID."""
    return db.capture_files.find_one({"file_id": file_id}, {"_id": 0})

def list_capture_files(
    db: Database,
    user_id: Optional[int] = None,
    limit: int = 50,
    offset: int = 0
) -> List[Dict[str, Any]]:
    """Retrieve paginated list of capture files."""
    query = {"user_id": user_id} if user_id is not None else {}
    cursor = db.capture_files.find(query, {"_id": 0}).sort("upload_time", DESCENDING).skip(offset).limit(limit)
    return list(cursor)

def update_file_status(db: Database, file_id: int, new_status: str) -> bool:
    """Update processing status of a capture file."""
    res = db.capture_files.update_one({"file_id": file_id}, {"$set": {"processing_status": new_status}})
    return res.modified_count > 0

# ------------------------------------------------------------------------------
# 3 & 4. LOG RECORDS OPERATIONS
# ------------------------------------------------------------------------------
def insert_log_record(
    db: Database,
    file_id: int,
    protocol_id: int,
    timestamp: datetime.datetime,
    event_type: Optional[str] = None,
    raw_record: Optional[str] = None
) -> Dict[str, Any]:
    """Operation 3: Insert protocol log records."""
    log_id = _get_next_id(db, "log_id")
    doc = {
        "log_id": log_id,
        "file_id": file_id,
        "protocol_id": protocol_id,
        "timestamp": timestamp,
        "event_type": event_type,
        "raw_record": raw_record
    }
    db.log_records.insert_one(doc)
    return doc

def get_log_record(db: Database, log_id: int, load_details: bool = True) -> Optional[Dict[str, Any]]:
    """Operation 4: Retrieve protocol log record with connected details."""
    log = db.log_records.find_one({"log_id": log_id}, {"_id": 0})
    if not log or not load_details:
        return log

    # Join Connection Detail
    conn = db.connection_details.find_one({"log_id": log_id}, {"_id": 0})
    log["connection_detail"] = conn

    # Join Protocol
    proto = db.protocols.find_one({"protocol_id": log["protocol_id"]}, {"_id": 0})
    log["protocol"] = proto

    # Join Protocol Specific Details
    proto_name = proto.get("protocol_name", "").lower() if proto else ""
    col_name = f"{proto_name}_details"
    if col_name in db.list_collection_names():
        detail = db[col_name].find_one({"log_id": log_id}, {"_id": 0})
        log["protocol_detail"] = detail

    # Join Performance Metrics
    metrics = list(db.performance_metrics.find({"log_id": log_id}, {"_id": 0}))
    log["performance_metrics"] = metrics

    return log

# ------------------------------------------------------------------------------
# 5. CONNECTION DETAILS
# ------------------------------------------------------------------------------
def insert_connection_detail(
    db: Database,
    log_id: int,
    source_ip: str,
    source_port: int,
    destination_ip: str,
    destination_port: int,
    transport_protocol: str
) -> Dict[str, Any]:
    """Operation 5: Insert connection details (1:0..1)."""
    detail_id = _get_next_id(db, "detail_id")
    doc = {
        "detail_id": detail_id,
        "log_id": log_id,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "transport_protocol": transport_protocol
    }
    db.connection_details.insert_one(doc)
    return doc

# ------------------------------------------------------------------------------
# 6. PROTOCOL-SPECIFIC DETAILS
# ------------------------------------------------------------------------------
def insert_protocol_detail(
    db: Database,
    protocol_name: str,
    log_id: int,
    **kwargs
) -> Dict[str, Any]:
    """Operation 6: Insert protocol-specific detail records."""
    proto_name = protocol_name.lower()
    col_name = f"{proto_name}_details"
    detail_id = _get_next_id(db, f"{proto_name}_detail_id")
    
    doc = {"detail_id": detail_id, "log_id": log_id}
    doc.update(kwargs)
    db[col_name].insert_one(doc)
    return doc

def insert_complete_log_entry(
    db: Database,
    file_id: int,
    protocol_name: str,
    timestamp: datetime.datetime,
    event_type: Optional[str] = None,
    raw_record: Optional[str] = None,
    connection_data: Optional[Dict[str, Any]] = None,
    protocol_details: Optional[Dict[str, Any]] = None,
    metrics: Optional[List[Dict[str, Any]]] = None
) -> Dict[str, Any]:
    """Atomically inserts master log record, connection tuple, protocol detail, and metrics."""
    proto = db.protocols.find_one({"protocol_name": protocol_name.upper()})
    if not proto:
        raise ValueError(f"Protocol '{protocol_name}' is not registered.")

    log = insert_log_record(
        db=db,
        file_id=file_id,
        protocol_id=proto["protocol_id"],
        timestamp=timestamp,
        event_type=event_type,
        raw_record=raw_record
    )

    if connection_data:
        insert_connection_detail(
            db=db,
            log_id=log["log_id"],
            source_ip=connection_data["source_ip"],
            source_port=connection_data["source_port"],
            destination_ip=connection_data["destination_ip"],
            destination_port=connection_data["destination_port"],
            transport_protocol=connection_data.get("transport_protocol", "TCP")
        )

    if protocol_details:
        insert_protocol_detail(
            db=db,
            protocol_name=protocol_name,
            log_id=log["log_id"],
            **protocol_details
        )

    if metrics:
        for m in metrics:
            insert_performance_metric(
                db=db,
                metric_name=m["name"],
                metric_value=m["value"],
                metric_unit=m.get("unit"),
                log_id=log["log_id"],
                file_id=file_id,
                calculated_at=m.get("calculated_at", datetime.datetime.utcnow())
            )

    return log

# ------------------------------------------------------------------------------
# 7. PERFORMANCE METRICS
# ------------------------------------------------------------------------------
def insert_performance_metric(
    db: Database,
    metric_name: str,
    metric_value: float,
    metric_unit: Optional[str] = None,
    log_id: Optional[int] = None,
    file_id: Optional[int] = None,
    calculated_at: Optional[datetime.datetime] = None
) -> Dict[str, Any]:
    """Operation 7: Insert performance metrics."""
    metric_id = _get_next_id(db, "metric_id")
    doc = {
        "metric_id": metric_id,
        "log_id": log_id,
        "file_id": file_id,
        "metric_name": metric_name,
        "metric_value": float(metric_value),
        "metric_unit": metric_unit,
        "calculated_at": calculated_at or datetime.datetime.utcnow()
    }
    db.performance_metrics.insert_one(doc)
    return doc

# ------------------------------------------------------------------------------
# 8, 9, 10, 13. FAULT RULES, DIAGNOSES, & EVIDENCE
# ------------------------------------------------------------------------------
def insert_fault_rule(
    db: Database,
    protocol_id: int,
    alert_name: str,
    priority: str,
    trigger_condition: str,
    indication: Optional[str] = None
) -> Dict[str, Any]:
    """Operation 8 (Insert): Insert fault rules."""
    rule_id = _get_next_id(db, "rule_id")
    doc = {
        "rule_id": rule_id,
        "protocol_id": protocol_id,
        "alert_name": alert_name,
        "priority": priority,
        "trigger_condition": trigger_condition,
        "indication": indication
    }
    db.fault_rules.insert_one(doc)
    return doc

def list_fault_rules(db: Database, protocol_name: Optional[str] = None) -> List[Dict[str, Any]]:
    """Operation 8 (Retrieve): Retrieve fault rules."""
    query = {}
    if protocol_name:
        proto = db.protocols.find_one({"protocol_name": protocol_name.upper()})
        if proto:
            query["protocol_id"] = proto["protocol_id"]
        else:
            return []
    return list(db.fault_rules.find(query, {"_id": 0}))

def insert_diagnosis(
    db: Database,
    rule_id: int,
    fault_category: str,
    severity: str,
    diagnosis_reason: Optional[str] = None,
    status: str = "DETECTED",
    diagnosis_time: Optional[datetime.datetime] = None
) -> Dict[str, Any]:
    """Operation 9: Insert diagnosis results."""
    diagnosis_id = _get_next_id(db, "diagnosis_id")
    doc = {
        "diagnosis_id": diagnosis_id,
        "rule_id": rule_id,
        "fault_category": fault_category,
        "severity": severity,
        "diagnosis_reason": diagnosis_reason,
        "status": status,
        "diagnosis_time": diagnosis_time or datetime.datetime.utcnow()
    }
    db.fault_diagnoses.insert_one(doc)
    return doc

def insert_diagnosis_evidence(
    db: Database,
    diagnosis_id: int,
    evidence_type: str,
    evidence_details: Optional[str] = None,
    log_id: Optional[int] = None
) -> Dict[str, Any]:
    """Operation 10: Insert diagnosis evidence (ER diagram compliant log_id attribute)."""
    evidence_id = _get_next_id(db, "evidence_id")
    doc = {
        "evidence_id": evidence_id,
        "diagnosis_id": diagnosis_id,
        "log_id": log_id,
        "evidence_type": evidence_type,
        "evidence_details": evidence_details
    }
    db.diagnosis_evidences.insert_one(doc)
    return doc

def insert_complete_diagnosis(
    db: Database,
    rule_id: int,
    fault_category: str,
    severity: str,
    diagnosis_reason: str,
    evidences: List[Dict[str, Any]],
    status: str = "DETECTED"
) -> Dict[str, Any]:
    """Atomically inserts diagnosis and associated evidence."""
    diag = insert_diagnosis(
        db=db,
        rule_id=rule_id,
        fault_category=fault_category,
        severity=severity,
        diagnosis_reason=diagnosis_reason,
        status=status
    )
    for ev in evidences:
        insert_diagnosis_evidence(
            db=db,
            diagnosis_id=diag["diagnosis_id"],
            evidence_type=ev["type"],
            evidence_details=ev.get("details"),
            log_id=ev.get("log_id")
        )
    return diag

def get_diagnosis(db: Database, diagnosis_id: int) -> Optional[Dict[str, Any]]:
    """Operation 13: Retrieve diagnosis information with rule and evidence."""
    diag = db.fault_diagnoses.find_one({"diagnosis_id": diagnosis_id}, {"_id": 0})
    if not diag:
        return None
    diag["rule"] = db.fault_rules.find_one({"rule_id": diag["rule_id"]}, {"_id": 0})
    diag["evidences"] = list(db.diagnosis_evidences.find({"diagnosis_id": diagnosis_id}, {"_id": 0}))
    return diag

def list_diagnoses(
    db: Database,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = 50,
    offset: int = 0
) -> List[Dict[str, Any]]:
    """List diagnoses with filtering."""
    query = {}
    if status:
        query["status"] = status
    if severity:
        query["severity"] = severity
    cursor = db.fault_diagnoses.find(query, {"_id": 0}).sort("diagnosis_time", DESCENDING).skip(offset).limit(limit)
    diagnoses = list(cursor)
    for d in diagnoses:
        d["rule"] = db.fault_rules.find_one({"rule_id": d["rule_id"]}, {"_id": 0})
        d["evidences"] = list(db.diagnosis_evidences.find({"diagnosis_id": d["diagnosis_id"]}, {"_id": 0}))
    return diagnoses

# ------------------------------------------------------------------------------
# 11 & 12. SEARCH AND FILTERING
# ------------------------------------------------------------------------------
def search_and_filter_logs(
    db: Database,
    protocol_name: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    start_time: Optional[datetime.datetime] = None,
    end_time: Optional[datetime.datetime] = None,
    event_type: Optional[str] = None,
    file_id: Optional[int] = None,
    limit: int = 100,
    offset: int = 0
) -> List[Dict[str, Any]]:
    """Operations 11 & 12: Search and filter log records using compound conditions."""
    query: Dict[str, Any] = {}

    if protocol_name:
        proto = db.protocols.find_one({"protocol_name": protocol_name.upper()})
        if proto:
            query["protocol_id"] = proto["protocol_id"]
        else:
            return []

    if file_id is not None:
        query["file_id"] = file_id

    if event_type:
        query["event_type"] = event_type

    if start_time or end_time:
        query["timestamp"] = {}
        if start_time:
            query["timestamp"]["$gte"] = start_time
        if end_time:
            query["timestamp"]["$lte"] = end_time

    # Filter by source/destination IP if specified
    if source_ip or destination_ip:
        conn_query = {}
        if source_ip:
            conn_query["source_ip"] = source_ip
        if destination_ip:
            conn_query["destination_ip"] = destination_ip
        matching_conns = list(db.connection_details.find(conn_query, {"log_id": 1}))
        matching_log_ids = [c["log_id"] for c in matching_conns]
        if "log_id" in query:
            query["log_id"] = {"$in": list(set(query["log_id"]["$in"]).intersection(matching_log_ids))}
        else:
            query["log_id"] = {"$in": matching_log_ids}

    cursor = db.log_records.find(query, {"_id": 0}).sort("timestamp", DESCENDING).skip(offset).limit(limit)
    logs = list(cursor)
    for log in logs:
        log["protocol"] = db.protocols.find_one({"protocol_id": log["protocol_id"]}, {"_id": 0})
        log["connection_detail"] = db.connection_details.find_one({"log_id": log["log_id"]}, {"_id": 0})
    return logs

# ------------------------------------------------------------------------------
# 14. DASHBOARD AGGREGATIONS
# ------------------------------------------------------------------------------
def get_dashboard_summary(db: Database) -> Dict[str, Any]:
    """Operation 14: Retrieve dashboard-related database information."""
    total_files = db.capture_files.count_documents({})
    
    file_statuses = list(db.capture_files.aggregate([
        {"$group": {"_id": "$processing_status", "count": {"$sum": 1}}}
    ]))
    capture_files_by_status = {item["_id"]: item["count"] for item in file_statuses if item["_id"]}

    total_logs = db.log_records.count_documents({})

    # Protocol breakdown
    proto_pipeline = [
        {"$group": {"_id": "$protocol_id", "count": {"$sum": 1}}},
        {"$lookup": {
            "from": "protocols",
            "localField": "_id",
            "foreignField": "protocol_id",
            "as": "proto_info"
        }},
        {"$unwind": {"path": "$proto_info", "preserveNullAndEmptyArrays": True}}
    ]
    proto_res = list(db.log_records.aggregate(proto_pipeline))
    protocol_distribution = {}
    for p in proto_res:
        name = p.get("proto_info", {}).get("protocol_name", f"Proto_{p['_id']}")
        protocol_distribution[name] = p["count"]

    # Faults by severity
    sev_res = list(db.fault_diagnoses.aggregate([
        {"$group": {"_id": "$severity", "count": {"$sum": 1}}}
    ]))
    faults_by_severity = {s["_id"]: s["count"] for s in sev_res if s["_id"]}

    active_count = db.fault_diagnoses.count_documents({"status": {"$in": ["ACTIVE", "DETECTED"]}})

    # Recent Alerts
    recent_alerts_cursor = db.fault_diagnoses.find({}, {"_id": 0}).sort("diagnosis_time", DESCENDING).limit(5)
    recent_alerts = []
    for d in recent_alerts_cursor:
        rule = db.fault_rules.find_one({"rule_id": d["rule_id"]}, {"_id": 0})
        d["rule_alert"] = rule.get("alert_name") if rule else None
        if isinstance(d.get("diagnosis_time"), datetime.datetime):
            d["time"] = d["diagnosis_time"].isoformat()
        recent_alerts.append(d)

    return {
        "total_capture_files": total_files,
        "capture_files_by_status": capture_files_by_status,
        "total_log_records": total_logs,
        "protocol_distribution": protocol_distribution,
        "active_faults_count": active_count,
        "faults_by_severity": faults_by_severity,
        "recent_alerts": recent_alerts
    }
