"""
LOG_RECORD and CONNECTION_DETAIL Models
Represents parsed protocol log entries and transport connection tuples.
"""
import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, Index
from sqlalchemy.orm import relationship
from .base import Base, BaseModelMixin

class LogRecord(Base, BaseModelMixin):
    __tablename__ = "log_records"

    log_id = Column(Integer, primary_key=True, autoincrement=True)
    file_id = Column(Integer, ForeignKey("capture_files.file_id", ondelete="CASCADE"), nullable=False)
    protocol_id = Column(Integer, ForeignKey("protocols.protocol_id"), nullable=False)
    timestamp = Column(DateTime, nullable=False)
    event_type = Column(String(50), nullable=True)
    raw_record = Column(Text, nullable=True)

    __table_args__ = (
        Index("idx_log_records_file_id", "file_id"),
        Index("idx_log_records_protocol_id", "protocol_id"),
        Index("idx_log_records_timestamp", "timestamp"),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8"}
    )

    # Relationships
    capture_file = relationship("CaptureFile", back_populates="log_records")
    protocol = relationship("Protocol", back_populates="log_records")
    
    # 1:0..1 relationship with CONNECTION_DETAIL
    connection_detail = relationship(
        "ConnectionDetail",
        back_populates="log_record",
        uselist=False,
        cascade="all, delete-orphan"
    )
    
    # 1:0..N relationship with PERFORMANCE_METRIC
    performance_metrics = relationship(
        "PerformanceMetric",
        back_populates="log_record",
        cascade="all, delete-orphan"
    )

    # Protocol-specific 1:0..1 relationships
    dhcp_detail = relationship("DhcpDetail", back_populates="log_record", uselist=False, cascade="all, delete-orphan")
    dns_detail = relationship("DnsDetail", back_populates="log_record", uselist=False, cascade="all, delete-orphan")
    dnssec_detail = relationship("DnssecDetail", back_populates="log_record", uselist=False, cascade="all, delete-orphan")
    ftp_detail = relationship("FtpDetail", back_populates="log_record", uselist=False, cascade="all, delete-orphan")
    http_detail = relationship("HttpDetail", back_populates="log_record", uselist=False, cascade="all, delete-orphan")
    smtp_detail = relationship("SmtpDetail", back_populates="log_record", uselist=False, cascade="all, delete-orphan")
    snmp_detail = relationship("SnmpDetail", back_populates="log_record", uselist=False, cascade="all, delete-orphan")

    def __repr__(self):
        return f"<LogRecord(log_id={self.log_id}, protocol_id={self.protocol_id}, event_type='{self.event_type}', timestamp='{self.timestamp}')>"


class ConnectionDetail(Base, BaseModelMixin):
    __tablename__ = "connection_details"

    detail_id = Column(Integer, primary_key=True, autoincrement=True)
    log_id = Column(Integer, ForeignKey("log_records.log_id", ondelete="CASCADE"), unique=True, nullable=False)
    source_ip = Column(String(45), nullable=False)
    source_port = Column(Integer, nullable=False)
    destination_ip = Column(String(45), nullable=False)
    destination_port = Column(Integer, nullable=False)
    transport_protocol = Column(String(10), nullable=False)

    __table_args__ = (
        Index("idx_conn_details_source_ip", "source_ip"),
        Index("idx_conn_details_dest_ip", "destination_ip"),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8"}
    )

    # Relationship back to LOG_RECORD
    log_record = relationship("LogRecord", back_populates="connection_detail")

    def __repr__(self):
        return (
            f"<ConnectionDetail(detail_id={self.detail_id}, "
            f"{self.source_ip}:{self.source_port} -> {self.destination_ip}:{self.destination_port} [{self.transport_protocol}])>"
        )
