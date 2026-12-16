"""
PERFORMANCE_METRIC Model
Represents quantitative network performance indicators (latency, jitter, throughput, packet loss, etc.)
Supports both individual log record metrics and capture file/session level aggregates.
"""
import datetime
from sqlalchemy import Column, Integer, Float, String, DateTime, ForeignKey, Index
from sqlalchemy.orm import relationship
from .base import Base, BaseModelMixin

class PerformanceMetric(Base, BaseModelMixin):
    __tablename__ = "performance_metrics"

    metric_id = Column(Integer, primary_key=True, autoincrement=True)
    log_id = Column(Integer, ForeignKey("log_records.log_id", ondelete="CASCADE"), nullable=True, index=True)
    file_id = Column(Integer, ForeignKey("capture_files.file_id", ondelete="CASCADE"), nullable=True, index=True)
    metric_name = Column(String(100), nullable=False)
    metric_value = Column(Float, nullable=False)
    metric_unit = Column(String(20), nullable=True)
    calculated_at = Column(DateTime, default=datetime.datetime.utcnow, nullable=False)

    # Relationships
    log_record = relationship("LogRecord", back_populates="performance_metrics")
    capture_file = relationship("CaptureFile", back_populates="performance_metrics")

    def __repr__(self):
        return f"<PerformanceMetric(metric_id={self.metric_id}, name='{self.metric_name}', value={self.metric_value} {self.metric_unit})>"
