"""
CAPTURE_FILE Model
Represents uploaded network capture files (e.g. PCAP, trace, log).
"""
import datetime
from sqlalchemy import Column, Integer, BigInteger, String, DateTime, ForeignKey, Index
from sqlalchemy.orm import relationship
from .base import Base, BaseModelMixin

class CaptureFile(Base, BaseModelMixin):
    __tablename__ = "capture_files"

    file_id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False)
    file_name = Column(String(255), nullable=False)
    file_format = Column(String(20), nullable=False)
    file_size = Column(BigInteger, nullable=False)
    upload_time = Column(DateTime, default=datetime.datetime.utcnow, nullable=False)
    processing_status = Column(String(30), default="PENDING", nullable=False)

    __table_args__ = (
        Index("idx_capture_files_user_id", "user_id"),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8"}
    )

    # Relationships
    user = relationship("User", back_populates="capture_files")
    log_records = relationship("LogRecord", back_populates="capture_file", cascade="all, delete-orphan")
    performance_metrics = relationship("PerformanceMetric", back_populates="capture_file", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<CaptureFile(file_id={self.file_id}, file_name='{self.file_name}', status='{self.processing_status}')>"
