"""
PROTOCOL Model
Represents supported network protocols: HTTP, FTP, DNS, DNSSEC, DHCP, SMTP, SNMP.
"""
from sqlalchemy import Column, Integer, String, Text
from sqlalchemy.orm import relationship
from .base import Base, BaseModelMixin

class Protocol(Base, BaseModelMixin):
    __tablename__ = "protocols"

    protocol_id = Column(Integer, primary_key=True, autoincrement=True)
    protocol_name = Column(String(30), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)

    # Relationships
    log_records = relationship("LogRecord", back_populates="protocol")
    fault_rules = relationship("FaultRule", back_populates="protocol")

    def __repr__(self):
        return f"<Protocol(protocol_id={self.protocol_id}, protocol_name='{self.protocol_name}')>"
