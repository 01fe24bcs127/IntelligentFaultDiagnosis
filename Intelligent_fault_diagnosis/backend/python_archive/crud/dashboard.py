"""
Dashboard Queries Module
Operation 14: Retrieve aggregated metrics and diagnostic statistics for E5 Fault Visualization & Alert Engine.
"""
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from sqlalchemy import func
from models import (
    CaptureFile,
    LogRecord,
    Protocol,
    FaultDiagnosis,
    FaultRule,
    PerformanceMetric
)

def get_dashboard_summary(session: Session) -> Dict[str, Any]:
    """
    Computes an aggregated overview of the current network monitoring state.
    Designed to serve the E5 web dashboard KPI updates.
    """
    # 1. Capture files counts
    total_files = session.query(func.count(CaptureFile.file_id)).scalar() or 0
    file_status_counts = dict(
        session.query(CaptureFile.processing_status, func.count(CaptureFile.file_id))
        .group_by(CaptureFile.processing_status)
        .all()
    )

    # 2. Total log records
    total_logs = session.query(func.count(LogRecord.log_id)).scalar() or 0

    # 3. Protocol log distribution
    proto_counts_raw = (
        session.query(Protocol.protocol_name, func.count(LogRecord.log_id))
        .outerjoin(LogRecord, Protocol.protocol_id == LogRecord.protocol_id)
        .group_by(Protocol.protocol_name)
        .all()
    )
    protocol_distribution = {name: count for name, count in proto_counts_raw}

    # 4. Fault Diagnoses by Severity
    severity_counts = dict(
        session.query(FaultDiagnosis.severity, func.count(FaultDiagnosis.diagnosis_id))
        .group_by(FaultDiagnosis.severity)
        .all()
    )

    # 5. Active Diagnoses Count
    active_diagnoses = (
        session.query(func.count(FaultDiagnosis.diagnosis_id))
        .filter(FaultDiagnosis.status.in_(["ACTIVE", "DETECTED"]))
        .scalar() or 0
    )

    # 6. Recent 5 Alerts
    recent_alerts_raw = (
        session.query(FaultDiagnosis)
        .join(FaultRule, FaultDiagnosis.rule_id == FaultRule.rule_id)
        .order_by(FaultDiagnosis.diagnosis_time.desc())
        .limit(5)
        .all()
    )
    recent_alerts = [
        {
            "diagnosis_id": d.diagnosis_id,
            "category": d.fault_category,
            "severity": d.severity,
            "reason": d.diagnosis_reason,
            "status": d.status,
            "time": d.diagnosis_time.isoformat() if d.diagnosis_time else None,
            "rule_alert": d.rule.alert_name if d.rule else None
        }
        for d in recent_alerts_raw
    ]

    return {
        "total_capture_files": total_files,
        "capture_files_by_status": file_status_counts,
        "total_log_records": total_logs,
        "protocol_distribution": protocol_distribution,
        "active_faults_count": active_diagnoses,
        "faults_by_severity": severity_counts,
        "recent_alerts": recent_alerts
    }
