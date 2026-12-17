"""
Engine E1: Protocol Data Management Engine Service Interface
Coordinates inter-engine database interactions:
- E2 -> E1: Data Ingestion (stores extracted protocol information and metrics)
- E4 <-> E1: Retrieval of logs and fault rules, submission of diagnoses and evidence
- E5 <-> E1: Dashboard queries, log filtering, and alert feeds
"""
from datetime import datetime
from typing import Dict, Any, List, Optional
from config.database import get_db_session
from crud import (
    insert_complete_log_entry,
    insert_capture_file,
    update_file_status,
    search_and_filter_logs,
    list_fault_rules,
    insert_complete_diagnosis,
    list_diagnoses,
    get_dashboard_summary
)
from models import Protocol

class ProtocolDataManagementService:
    """Central E1 Engine service facade providing transactional data access."""

    # --------------------------------------------------------------------------
    # E2 Interface: Ingestion of Extracted Protocol Records & Metrics
    # --------------------------------------------------------------------------
    @staticmethod
    def ingest_protocol_record(
        file_id: int,
        protocol_name: str,
        timestamp: datetime,
        event_type: Optional[str] = None,
        raw_record: Optional[str] = None,
        connection_data: Optional[Dict[str, Any]] = None,
        protocol_details: Optional[Dict[str, Any]] = None,
        metrics: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        """
        Invoked by E2 (Protocol Monitoring Engine) to persist validated protocol data.
        Executes within an atomic transaction.
        """
        with get_db_session() as session:
            log = insert_complete_log_entry(
                session=session,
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
                "log_id": log.log_id,
                "file_id": file_id,
                "protocol": protocol_name,
                "timestamp": log.timestamp.isoformat()
            }

    # --------------------------------------------------------------------------
    # E3 Interface: Capture File Ingestion and Status Lifecycle
    # --------------------------------------------------------------------------
    @staticmethod
    def register_capture_file(
        user_id: int,
        file_name: str,
        file_format: str,
        file_size: int
    ) -> int:
        """Invoked by E3 (Concurrent Log Processing Engine) when a new file task is queued."""
        with get_db_session() as session:
            cap = insert_capture_file(
                session=session,
                user_id=user_id,
                file_name=file_name,
                file_format=file_format,
                file_size=file_size,
                processing_status="PROCESSING"
            )
            return cap.file_id

    @staticmethod
    def update_capture_status(file_id: int, status: str):
        """Updates file processing status (e.g. COMPLETED, FAILED)."""
        with get_db_session() as session:
            update_file_status(session, file_id, status)

    # --------------------------------------------------------------------------
    # E4 Interface: Fault Analysis Support
    # --------------------------------------------------------------------------
    @staticmethod
    def get_fault_rules_for_engine(protocol_name: Optional[str] = None) -> List[Dict[str, Any]]:
        """Invoked by E4 to retrieve predefined detection rules."""
        with get_db_session() as session:
            rules = list_fault_rules(session, protocol_name=protocol_name)
            return [
                {
                    "rule_id": r.rule_id,
                    "protocol": r.protocol.protocol_name,
                    "alert_name": r.alert_name,
                    "priority": r.priority,
                    "trigger_condition": r.trigger_condition,
                    "indication": r.indication
                }
                for r in rules
            ]

    @staticmethod
    def get_logs_for_analysis(
        protocol_name: Optional[str] = None,
        file_id: Optional[int] = None,
        limit: int = 200
    ) -> List[Dict[str, Any]]:
        """Invoked by E4 to fetch records requiring correlation or rule evaluation."""
        with get_db_session() as session:
            logs = search_and_filter_logs(
                session=session,
                protocol_name=protocol_name,
                file_id=file_id,
                limit=limit
            )
            return [l.to_dict() for l in logs]

    @staticmethod
    def submit_diagnosis_result(
        rule_id: int,
        fault_category: str,
        severity: str,
        diagnosis_reason: str,
        evidences: List[Dict[str, Any]]
    ) -> int:
        """
        Invoked by E4 to submit an identified fault and supporting evidence records.
        """
        with get_db_session() as session:
            diag = insert_complete_diagnosis(
                session=session,
                rule_id=rule_id,
                fault_category=fault_category,
                severity=severity,
                diagnosis_reason=diagnosis_reason,
                evidences=evidences,
                status="ACTIVE"
            )
            return diag.diagnosis_id

    # --------------------------------------------------------------------------
    # E5 Interface: Fault Visualization & Alert Engine (Dashboard Queries)
    # --------------------------------------------------------------------------
    @staticmethod
    def get_dashboard_data() -> Dict[str, Any]:
        """Invoked by E5 web dashboard for periodic KPI refresh."""
        with get_db_session() as session:
            return get_dashboard_summary(session)

    @staticmethod
    def query_filtered_logs(
        protocol: Optional[str] = None,
        source_ip: Optional[str] = None,
        dest_ip: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        """Invoked by E5 search interface for log filtering."""
        with get_db_session() as session:
            records = search_and_filter_logs(
                session=session,
                protocol_name=protocol,
                source_ip=source_ip,
                destination_ip=dest_ip,
                start_time=start_time,
                end_time=end_time,
                limit=limit,
                offset=offset
            )
            return [r.to_dict() for r in records]
