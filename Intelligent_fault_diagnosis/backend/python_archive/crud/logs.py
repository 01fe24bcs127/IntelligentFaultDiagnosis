"""
Protocol Logs CRUD and Query Operations
Covers Operations 3, 4, 5, 6, 11, 12:
- Insert & retrieve log records
- Insert connection details
- Insert protocol-specific details (DHCP, DNS, DNSSEC, FTP, HTTP, SMTP, SNMP)
- Multi-table atomic insertion with transaction safety
- High performance indexed search and multi-criteria filtering
"""
from datetime import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session, joinedload
from models import (
    LogRecord,
    ConnectionDetail,
    Protocol,
    DhcpDetail,
    DnsDetail,
    DnssecDetail,
    FtpDetail,
    HttpDetail,
    SmtpDetail,
    SnmpDetail,
    PerformanceMetric
)

def insert_log_record(
    session: Session,
    file_id: int,
    protocol_id: int,
    timestamp: datetime,
    event_type: Optional[str] = None,
    raw_record: Optional[str] = None
) -> LogRecord:
    """Inserts a single log record."""
    log = LogRecord(
        file_id=file_id,
        protocol_id=protocol_id,
        timestamp=timestamp,
        event_type=event_type,
        raw_record=raw_record
    )
    session.add(log)
    session.flush()
    return log

def get_log_record(session: Session, log_id: int, load_details: bool = True) -> Optional[LogRecord]:
    """Retrieves a single log record with its associated connection and protocol details."""
    query = session.query(LogRecord)
    if load_details:
        query = query.options(
            joinedload(LogRecord.protocol),
            joinedload(LogRecord.connection_detail),
            joinedload(LogRecord.dhcp_detail),
            joinedload(LogRecord.dns_detail),
            joinedload(LogRecord.dnssec_detail),
            joinedload(LogRecord.ftp_detail),
            joinedload(LogRecord.http_detail),
            joinedload(LogRecord.smtp_detail),
            joinedload(LogRecord.snmp_detail),
            joinedload(LogRecord.performance_metrics)
        )
    return query.filter(LogRecord.log_id == log_id).first()

def insert_connection_detail(
    session: Session,
    log_id: int,
    source_ip: str,
    source_port: int,
    destination_ip: str,
    destination_port: int,
    transport_protocol: str
) -> ConnectionDetail:
    """Inserts connection details (1:0..1) for a given log record."""
    conn = ConnectionDetail(
        log_id=log_id,
        source_ip=source_ip,
        source_port=source_port,
        destination_ip=destination_ip,
        destination_port=destination_port,
        transport_protocol=transport_protocol
    )
    session.add(conn)
    session.flush()
    return conn

def insert_protocol_detail(
    session: Session,
    protocol_name: str,
    log_id: int,
    **kwargs
) -> Any:
    """Dynamically instantiates and persists the appropriate protocol detail record."""
    proto_upper = protocol_name.upper()
    detail_model = None

    if proto_upper == "HTTP":
        detail_model = HttpDetail(
            log_id=log_id,
            method=kwargs.get("method"),
            host=kwargs.get("host"),
            uri=kwargs.get("uri"),
            status_code=kwargs.get("status_code"),
            user_agent=kwargs.get("user_agent"),
            http_version=kwargs.get("http_version")
        )
    elif proto_upper == "DNS":
        detail_model = DnsDetail(
            log_id=log_id,
            transaction_id=kwargs.get("transaction_id"),
            query_name=kwargs.get("query_name"),
            response_code=kwargs.get("response_code"),
            answer_count=kwargs.get("answer_count", 0),
            is_response=kwargs.get("is_response", False),
            recursion_requested=kwargs.get("recursion_requested", False)
        )
    elif proto_upper == "DNSSEC":
        detail_model = DnssecDetail(
            log_id=log_id,
            query_name=kwargs.get("query_name"),
            record_type=kwargs.get("record_type"),
            key_tag=kwargs.get("key_tag")
        )
    elif proto_upper == "DHCP":
        detail_model = DhcpDetail(
            log_id=log_id,
            transaction_id=kwargs.get("transaction_id"),
            message_type=kwargs.get("message_type"),
            client_mac=kwargs.get("client_mac"),
            client_addr=kwargs.get("client_addr"),
            requested_ip=kwargs.get("requested_ip"),
            assigned_ip=kwargs.get("assigned_ip"),
            assigned_addr=kwargs.get("assigned_addr"),
            server_addr=kwargs.get("server_addr"),
            lease_time=kwargs.get("lease_time")
        )
    elif proto_upper == "FTP":
        detail_model = FtpDetail(
            log_id=log_id,
            command=kwargs.get("command"),
            reply_code=kwargs.get("reply_code"),
            username=kwargs.get("username"),
            file_name=kwargs.get("file_name"),
            transfer_mode=kwargs.get("transfer_mode"),
            transfer_status=kwargs.get("transfer_status")
        )
    elif proto_upper == "SMTP":
        detail_model = SmtpDetail(
            log_id=log_id,
            command=kwargs.get("command"),
            mail_from=kwargs.get("mail_from"),
            rcpt_to=kwargs.get("rcpt_to"),
            reply_code=kwargs.get("reply_code"),
            reply_message=kwargs.get("reply_message"),
            tls_status=kwargs.get("tls_status")
        )
    elif proto_upper == "SNMP":
        detail_model = SnmpDetail(
            log_id=log_id,
            version=kwargs.get("version"),
            message_type=kwargs.get("message_type"),
            request_id=kwargs.get("request_id"),
            error_status=kwargs.get("error_status"),
            error_index=kwargs.get("error_index"),
            variable_binding_count=kwargs.get("variable_binding_count")
        )
    else:
        raise ValueError(f"Unsupported protocol detail type: {protocol_name}")

    session.add(detail_model)
    session.flush()
    return detail_model

def insert_complete_log_entry(
    session: Session,
    file_id: int,
    protocol_name: str,
    timestamp: datetime,
    event_type: Optional[str] = None,
    raw_record: Optional[str] = None,
    connection_data: Optional[Dict[str, Any]] = None,
    protocol_details: Optional[Dict[str, Any]] = None,
    metrics: Optional[List[Dict[str, Any]]] = None
) -> LogRecord:
    """
    Atomic multi-record insertion:
    Persists LOG_RECORD, CONNECTION_DETAIL, Protocol-specific Detail, and PERFORMANCE_METRICs
    under an ongoing transaction.
    """
    proto = session.query(Protocol).filter(Protocol.protocol_name == protocol_name.upper()).first()
    if not proto:
        raise ValueError(f"Protocol '{protocol_name}' is not registered in the system.")

    # 1. Insert master log record
    log = insert_log_record(
        session=session,
        file_id=file_id,
        protocol_id=proto.protocol_id,
        timestamp=timestamp,
        event_type=event_type,
        raw_record=raw_record
    )

    # 2. Insert 1:0..1 connection details if provided
    if connection_data:
        insert_connection_detail(
            session=session,
            log_id=log.log_id,
            source_ip=connection_data["source_ip"],
            source_port=connection_data["source_port"],
            destination_ip=connection_data["destination_ip"],
            destination_port=connection_data["destination_port"],
            transport_protocol=connection_data.get("transport_protocol", "TCP")
        )

    # 3. Insert protocol-specific detail (1:0..1) if provided
    if protocol_details:
        insert_protocol_detail(
            session=session,
            protocol_name=protocol_name,
            log_id=log.log_id,
            **protocol_details
        )

    # 4. Insert performance metrics if provided
    if metrics:
        for m in metrics:
            metric = PerformanceMetric(
                log_id=log.log_id,
                file_id=file_id,
                metric_name=m["name"],
                metric_value=m["value"],
                metric_unit=m.get("unit"),
                calculated_at=m.get("calculated_at", datetime.utcnow())
            )
            session.add(metric)
        session.flush()

    return log

def search_and_filter_logs(
    session: Session,
    protocol_name: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    event_type: Optional[str] = None,
    file_id: Optional[int] = None,
    limit: int = 100,
    offset: int = 0
) -> List[LogRecord]:
    """
    High-performance indexed query filtering on protocol, IP addresses, timestamp intervals, and event types.
    """
    query = session.query(LogRecord).outerjoin(LogRecord.protocol).outerjoin(LogRecord.connection_detail)

    if protocol_name:
        query = query.filter(Protocol.protocol_name == protocol_name.upper())

    if file_id is not None:
        query = query.filter(LogRecord.file_id == file_id)

    if source_ip:
        query = query.filter(ConnectionDetail.source_ip == source_ip)

    if destination_ip:
        query = query.filter(ConnectionDetail.destination_ip == destination_ip)

    if start_time:
        query = query.filter(LogRecord.timestamp >= start_time)

    if end_time:
        query = query.filter(LogRecord.timestamp <= end_time)

    if event_type:
        query = query.filter(LogRecord.event_type == event_type)

    query = query.options(
        joinedload(LogRecord.protocol),
        joinedload(LogRecord.connection_detail)
    ).order_by(LogRecord.timestamp.desc())

    return query.offset(offset).limit(limit).all()
