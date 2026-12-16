"""
Performance Metrics CRUD Operations
Operation 7: Insert and query quantitative network performance metrics.
"""
from datetime import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import func
from models import PerformanceMetric

def insert_performance_metric(
    session: Session,
    metric_name: str,
    metric_value: float,
    metric_unit: Optional[str] = None,
    log_id: Optional[int] = None,
    file_id: Optional[int] = None,
    calculated_at: Optional[datetime] = None
) -> PerformanceMetric:
    """Inserts a single performance metric associated with a log, a file, or both."""
    metric = PerformanceMetric(
        metric_name=metric_name,
        metric_value=metric_value,
        metric_unit=metric_unit,
        log_id=log_id,
        file_id=file_id,
        calculated_at=calculated_at or datetime.utcnow()
    )
    session.add(metric)
    session.flush()
    return metric

def get_metrics_by_file(session: Session, file_id: int) -> List[PerformanceMetric]:
    """Retrieves all performance metrics associated with a capture file."""
    return session.query(PerformanceMetric).filter(PerformanceMetric.file_id == file_id).all()

def get_metrics_by_log(session: Session, log_id: int) -> List[PerformanceMetric]:
    """Retrieves all performance metrics associated with a specific log record."""
    return session.query(PerformanceMetric).filter(PerformanceMetric.log_id == log_id).all()

def get_metrics_summary(session: Session, metric_name: Optional[str] = None) -> List[Dict[str, Any]]:
    """Calculates summary statistics (count, avg, min, max) for stored metrics."""
    query = session.query(
        PerformanceMetric.metric_name,
        PerformanceMetric.metric_unit,
        func.count(PerformanceMetric.metric_id).label("count"),
        func.avg(PerformanceMetric.metric_value).label("avg"),
        func.min(PerformanceMetric.metric_value).label("min"),
        func.max(PerformanceMetric.metric_value).label("max")
    )
    if metric_name:
        query = query.filter(PerformanceMetric.metric_name == metric_name)
    rows = query.group_by(PerformanceMetric.metric_name, PerformanceMetric.metric_unit).all()
    return [
        {
            "metric_name": r.metric_name,
            "metric_unit": r.metric_unit,
            "count": r.count,
            "avg": float(r.avg) if r.avg is not None else None,
            "min": float(r.min) if r.min is not None else None,
            "max": float(r.max) if r.max is not None else None,
        }
        for r in rows
    ]
