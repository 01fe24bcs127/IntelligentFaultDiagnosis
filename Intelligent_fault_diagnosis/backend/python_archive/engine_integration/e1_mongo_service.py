"""
Engine E1: Protocol Data Management Engine Service (MongoDB Backend)
Connects MongoDB database to E2, E3, E4, and E5:
- E2 -> E1: Ingests protocol records, connection tuples, and metrics
- E3 <-> E1: Capture file task registration and status tracking
- E4 <-> E1: Rule querying, log retrieval, and diagnosis submission
- E5 <-> E1: Dashboard queries and multi-criteria log filtering for visualization
"""
import datetime
from typing import Dict, Any, List, Optional
from config.mongo_db import get_mongo_db
from crud.mongo_ops import (
    insert_capture_file,
    update_file_status,
    insert_complete_log_entry,
    search_and_filter_logs,
    list_fault_rules,
    insert_complete_diagnosis,
    get_dashboard_summary
)

class MongoProtocolDataManagementService:
    """Service facade for inter-engine data operations backed by MongoDB."""

    # --------------------------------------------------------------------------
    # E2 Interface: Ingest protocol data & metrics
    # --------------------------------------------------------------------------
    @staticmethod
    def ingest_protocol_record(
        file_id: int,
        protocol_name: str,
        timestamp: datetime.datetime,
        event_type: Optional[str] = None,
        raw_record: Optional[str] = None,
        connection_data: Optional[Dict[str, Any]] = None,
        protocol_details: Optional[Dict[str, Any]] = None,
        metrics: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        """Invoked by E2 (Protocol Monitoring Engine) to persist protocol entries."""
        db = get_mongo_db()
        log = insert_complete_log_entry(
            db=db,
            file_id=file_id,
            protocol_name=protocol_name,
            timestamp=timestamp,
            event_type=event_type,
            raw_record=raw_record,
            connection_data=connection_data,
            protocol_details=protocol_details,
            metrics=metrics
        )
        return {
            "success": True,
            "log_id": log["log_id"],
            "file_id": file_id,
            "protocol": protocol_name,
            "timestamp": log["timestamp"].isoformat() if isinstance(log["timestamp"], datetime.datetime) else str(log["timestamp"])
        }

    # --------------------------------------------------------------------------
    # E3 Interface: Capture file registration and status tracking
    # --------------------------------------------------------------------------
    @staticmethod
    def register_capture_file(
        user_id: int,
        file_name: str,
        file_format: str,
        file_size: int
    ) -> int:
        """Invoked by E3 (Concurrent Log Processing Engine) to register queued file."""
        db = get_mongo_db()
        cap = insert_capture_file(
            db=db,
            user_id=user_id,
            file_name=file_name,
            file_format=file_format,
            file_size=file_size,
            processing_status="PROCESSING"
        )
        return cap["file_id"]

    @staticmethod
    def update_capture_status(file_id: int, status: str) -> bool:
        """Invoked by E3 to update file status."""
        db = get_mongo_db()
        return update_file_status(db, file_id, status)

    # --------------------------------------------------------------------------
    # E4 Interface: Fault analysis support
    # --------------------------------------------------------------------------
    @staticmethod
    def get_fault_rules_for_engine(protocol_name: Optional[str] = None) -> List[Dict[str, Any]]:
        """Invoked by E4 to retrieve detection rules."""
        db = get_mongo_db()
        return list_fault_rules(db, protocol_name=protocol_name)

    @staticmethod
    def get_logs_for_analysis(
        protocol_name: Optional[str] = None,
        file_id: Optional[int] = None,
        limit: int = 200
    ) -> List[Dict[str, Any]]:
        """Invoked by E4 to fetch records for correlation and rule evaluation."""
        db = get_mongo_db()
        return search_and_filter_logs(db, protocol_name=protocol_name, file_id=file_id, limit=limit)

    @staticmethod
    def submit_diagnosis_result(
        rule_id: int,
        fault_category: str,
        severity: str,
        diagnosis_reason: str,
        evidences: List[Dict[str, Any]]
    ) -> int:
        """Invoked by E4 to submit an identified fault and supporting evidence."""
        db = get_mongo_db()
        diag = insert_complete_diagnosis(
            db=db,
            rule_id=rule_id,
            fault_category=fault_category,
            severity=severity,
            diagnosis_reason=diagnosis_reason,
            evidences=evidences,
            status="ACTIVE"
        )
        return diag["diagnosis_id"]

    # --------------------------------------------------------------------------
    # E5 Interface: Fault Visualization & Dashboard Queries
    # --------------------------------------------------------------------------
    @staticmethod
    def get_dashboard_data() -> Dict[str, Any]:
        """Invoked by E5 web dashboard for periodic KPI refresh."""
        db = get_mongo_db()
        return get_dashboard_summary(db)

    @staticmethod
    def query_filtered_logs(
        protocol: Optional[str] = None,
        source_ip: Optional[str] = None,
        dest_ip: Optional[str] = None,
        start_time: Optional[datetime.datetime] = None,
        end_time: Optional[datetime.datetime] = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        """Invoked by E5 search interface for log filtering."""
        db = get_mongo_db()
        return search_and_filter_logs(
            db=db,
            protocol_name=protocol,
            source_ip=source_ip,
            destination_ip=dest_ip,
            start_time=start_time,
            end_time=end_time,
            limit=limit,
            offset=offset
        )
