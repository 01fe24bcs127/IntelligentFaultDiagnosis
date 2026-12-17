"""
CRUD Package
Exposes all 14 specified database operations across files, logs, metrics, faults, and dashboard modules.
"""
from .files import (
    insert_capture_file,
    get_capture_file,
    list_capture_files,
    update_file_status
)
from .logs import (
    insert_log_record,
    get_log_record,
    insert_connection_detail,
    insert_protocol_detail,
    insert_complete_log_entry,
    search_and_filter_logs
)
from .metrics import (
    insert_performance_metric,
    get_metrics_by_file,
    get_metrics_by_log,
    get_metrics_summary
)
from .faults import (
    insert_fault_rule,
    get_fault_rule,
    list_fault_rules,
    insert_diagnosis,
    insert_diagnosis_evidence,
    insert_complete_diagnosis,
    get_diagnosis,
    list_diagnoses
)
from .dashboard import get_dashboard_summary

__all__ = [
    "insert_capture_file",
    "get_capture_file",
    "list_capture_files",
    "update_file_status",
    "insert_log_record",
    "get_log_record",
    "insert_connection_detail",
    "insert_protocol_detail",
    "insert_complete_log_entry",
    "search_and_filter_logs",
    "insert_performance_metric",
    "get_metrics_by_file",
    "get_metrics_by_log",
    "get_metrics_summary",
    "insert_fault_rule",
    "get_fault_rule",
    "list_fault_rules",
    "insert_diagnosis",
    "insert_diagnosis_evidence",
    "insert_complete_diagnosis",
    "get_diagnosis",
    "list_diagnoses",
    "get_dashboard_summary",
]
