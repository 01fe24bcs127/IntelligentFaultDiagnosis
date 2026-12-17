"""
Fault Rules, Diagnoses, and Evidence CRUD Operations
Covers Operations 8, 9, 10, 13:
- Insert and retrieve fault rules
- Insert diagnosis results
- Insert diagnosis evidence (with ER-diagram compliant standalone log_id reference)
- Atomic multi-evidence diagnosis transaction
- Querying and filtering diagnoses by status and severity
"""
from datetime import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session, joinedload
from models import FaultRule, FaultDiagnosis, DiagnosisEvidence, Protocol

def insert_fault_rule(
    session: Session,
    protocol_id: int,
    alert_name: str,
    priority: str,
    trigger_condition: str,
    indication: Optional[str] = None
) -> FaultRule:
    """Inserts a new fault diagnosis rule."""
    rule = FaultRule(
        protocol_id=protocol_id,
        alert_name=alert_name,
        priority=priority,
        trigger_condition=trigger_condition,
        indication=indication
    )
    session.add(rule)
    session.flush()
    return rule

def get_fault_rule(session: Session, rule_id: int) -> Optional[FaultRule]:
    """Retrieves a fault rule by ID."""
    return session.query(FaultRule).options(joinedload(FaultRule.protocol)).filter(FaultRule.rule_id == rule_id).first()

def list_fault_rules(session: Session, protocol_name: Optional[str] = None) -> List[FaultRule]:
    """Lists fault rules, optionally filtered by protocol."""
    query = session.query(FaultRule).options(joinedload(FaultRule.protocol))
    if protocol_name:
        query = query.join(FaultRule.protocol).filter(Protocol.protocol_name == protocol_name.upper())
    return query.all()

def insert_diagnosis(
    session: Session,
    rule_id: int,
    fault_category: str,
    severity: str,
    diagnosis_reason: Optional[str] = None,
    status: str = "DETECTED",
    diagnosis_time: Optional[datetime] = None
) -> FaultDiagnosis:
    """Inserts a single fault diagnosis result."""
    diag = FaultDiagnosis(
        rule_id=rule_id,
        fault_category=fault_category,
        severity=severity,
        diagnosis_reason=diagnosis_reason,
        status=status,
        diagnosis_time=diagnosis_time or datetime.utcnow()
    )
    session.add(diag)
    session.flush()
    return diag

def insert_diagnosis_evidence(
    session: Session,
    diagnosis_id: int,
    evidence_type: str,
    evidence_details: Optional[str] = None,
    log_id: Optional[int] = None
) -> DiagnosisEvidence:
    """
    Inserts evidence linked to a diagnosis.
    Note: log_id is recorded as an integer attribute without a strict foreign key
    per the ER diagram specification.
    """
    evidence = DiagnosisEvidence(
        diagnosis_id=diagnosis_id,
        log_id=log_id,
        evidence_type=evidence_type,
        evidence_details=evidence_details
    )
    session.add(evidence)
    session.flush()
    return evidence

def insert_complete_diagnosis(
    session: Session,
    rule_id: int,
    fault_category: str,
    severity: str,
    diagnosis_reason: str,
    evidences: List[Dict[str, Any]],
    status: str = "DETECTED"
) -> FaultDiagnosis:
    """
    Atomically inserts a diagnosis along with all supporting evidence records.
    """
    diag = insert_diagnosis(
        session=session,
        rule_id=rule_id,
        fault_category=fault_category,
        severity=severity,
        diagnosis_reason=diagnosis_reason,
        status=status
    )
    for ev in evidences:
        insert_diagnosis_evidence(
            session=session,
            diagnosis_id=diag.diagnosis_id,
            evidence_type=ev["type"],
            evidence_details=ev.get("details"),
            log_id=ev.get("log_id")
        )
    return diag

def get_diagnosis(session: Session, diagnosis_id: int) -> Optional[FaultDiagnosis]:
    """Retrieves a diagnosis with associated rule, protocol, and evidence records."""
    return (
        session.query(FaultDiagnosis)
        .options(
            joinedload(FaultDiagnosis.rule).joinedload(FaultRule.protocol),
            joinedload(FaultDiagnosis.evidences)
        )
        .filter(FaultDiagnosis.diagnosis_id == diagnosis_id)
        .first()
    )

def list_diagnoses(
    session: Session,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = 50,
    offset: int = 0
) -> List[FaultDiagnosis]:
    """Lists diagnoses with filtering on status and severity."""
    query = session.query(FaultDiagnosis).options(
        joinedload(FaultDiagnosis.rule).joinedload(FaultRule.protocol),
        joinedload(FaultDiagnosis.evidences)
    )
    if status:
        query = query.filter(FaultDiagnosis.status == status)
    if severity:
        query = query.filter(FaultDiagnosis.severity == severity)
    return query.order_by(FaultDiagnosis.diagnosis_time.desc()).offset(offset).limit(limit).all()
