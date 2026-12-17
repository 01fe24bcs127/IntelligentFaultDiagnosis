"""
Fault Analysis Models: FAULT_RULE, FAULT_DIAGNOSIS, DIAGNOSIS_EVIDENCE
Represents predefined diagnostic rules, detected fault events, and diagnostic evidence.
"""
import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, Index
from sqlalchemy.orm import relationship
from .base import Base, BaseModelMixin

class FaultRule(Base, BaseModelMixin):
    __tablename__ = "fault_rules"

    rule_id = Column(Integer, primary_key=True, autoincrement=True)
    protocol_id = Column(Integer, ForeignKey("protocols.protocol_id"), nullable=False)
    alert_name = Column(String(100), nullable=False)
    priority = Column(String(20), nullable=False)
    trigger_condition = Column(Text, nullable=False)
    indication = Column(Text, nullable=True)

    __table_args__ = (
        Index("idx_fault_rules_protocol_id", "protocol_id"),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8"}
    )

    # Relationships
    protocol = relationship("Protocol", back_populates="fault_rules")
    diagnoses = relationship("FaultDiagnosis", back_populates="rule")

    def __repr__(self):
        return f"<FaultRule(rule_id={self.rule_id}, alert='{self.alert_name}', priority='{self.priority}')>"


class FaultDiagnosis(Base, BaseModelMixin):
    __tablename__ = "fault_diagnoses"

    diagnosis_id = Column(Integer, primary_key=True, autoincrement=True)
    rule_id = Column(Integer, ForeignKey("fault_rules.rule_id"), nullable=False)
    fault_category = Column(String(50), nullable=False)
    severity = Column(String(20), nullable=False)
    diagnosis_reason = Column(Text, nullable=True)
    diagnosis_time = Column(DateTime, default=datetime.datetime.utcnow, nullable=False)
    status = Column(String(30), default="DETECTED", nullable=False)

    __table_args__ = (
        Index("idx_fault_diagnoses_rule_id", "rule_id"),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8"}
    )

    # Relationships
    rule = relationship("FaultRule", back_populates="diagnoses")
    evidences = relationship("DiagnosisEvidence", back_populates="diagnosis", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<FaultDiagnosis(diagnosis_id={self.diagnosis_id}, category='{self.fault_category}', severity='{self.severity}', status='{self.status}')>"


class DiagnosisEvidence(Base, BaseModelMixin):
    __tablename__ = "diagnosis_evidences"

    evidence_id = Column(Integer, primary_key=True, autoincrement=True)
    diagnosis_id = Column(Integer, ForeignKey("fault_diagnoses.diagnosis_id", ondelete="CASCADE"), nullable=False)
    
    # IMPORTANT: The ER diagram intentionally does NOT contain a relationship line between LOG_RECORD and DIAGNOSIS_EVIDENCE.
    # Therefore, log_id is maintained as a standalone integer attribute without a foreign-key constraint.
    log_id = Column(Integer, nullable=True)
    
    evidence_type = Column(String(50), nullable=False)
    evidence_details = Column(Text, nullable=True)

    __table_args__ = (
        Index("idx_diag_evidence_diagnosis_id", "diagnosis_id"),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8"}
    )

    # Relationship
    diagnosis = relationship("FaultDiagnosis", back_populates="evidences")

    def __repr__(self):
        return f"<DiagnosisEvidence(evidence_id={self.evidence_id}, diag_id={self.diagnosis_id}, log_id={self.log_id}, type='{self.evidence_type}')>"
