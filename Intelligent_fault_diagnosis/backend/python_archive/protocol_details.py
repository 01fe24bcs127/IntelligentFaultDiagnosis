"""
Protocol Specific Detail Models
Represents detailed parsed headers and payloads for all 7 supported protocols:
DHCP, DNS, DNSSEC, FTP, HTTP, SMTP, SNMP.
Each detail record maintains a 1:0..1 relationship with LOG_RECORD.
"""
from sqlalchemy import Column, Integer, BigInteger, String, Text, Boolean, ForeignKey
from sqlalchemy.orm import relationship
from .base import Base, BaseModelMixin


class DhcpDetail(Base, BaseModelMixin):
    __tablename__ = "dhcp_details"

    detail_id = Column(Integer, primary_key=True, autoincrement=True)
    log_id = Column(Integer, ForeignKey("log_records.log_id", ondelete="CASCADE"), unique=True, nullable=False)
    transaction_id = Column(String(50), nullable=True)
    message_type = Column(String(30), nullable=True)
    client_mac = Column(String(30), nullable=True)
    client_addr = Column(String(45), nullable=True)
    requested_ip = Column(String(45), nullable=True)
    assigned_ip = Column(String(45), nullable=True)
    assigned_addr = Column(String(45), nullable=True)
    server_addr = Column(String(45), nullable=True)
    lease_time = Column(Integer, nullable=True)

    log_record = relationship("LogRecord", back_populates="dhcp_detail")

    def __repr__(self):
        return f"<DhcpDetail(detail_id={self.detail_id}, type='{self.message_type}', mac='{self.client_mac}', assigned_ip='{self.assigned_ip}')>"


class DnsDetail(Base, BaseModelMixin):
    __tablename__ = "dns_details"

    detail_id = Column(Integer, primary_key=True, autoincrement=True)
    log_id = Column(Integer, ForeignKey("log_records.log_id", ondelete="CASCADE"), unique=True, nullable=False)
    transaction_id = Column(String(50), nullable=True)
    query_name = Column(String(255), nullable=True)
    response_code = Column(String(30), nullable=True)
    answer_count = Column(Integer, default=0, nullable=True)
    is_response = Column(Boolean, default=False, nullable=True)
    recursion_requested = Column(Boolean, default=False, nullable=True)

    log_record = relationship("LogRecord", back_populates="dns_detail")

    def __repr__(self):
        return f"<DnsDetail(detail_id={self.detail_id}, query='{self.query_name}', rcode='{self.response_code}', answers={self.answer_count})>"


class DnssecDetail(Base, BaseModelMixin):
    __tablename__ = "dnssec_details"

    detail_id = Column(Integer, primary_key=True, autoincrement=True)
    log_id = Column(Integer, ForeignKey("log_records.log_id", ondelete="CASCADE"), unique=True, nullable=False)
    query_name = Column(String(255), nullable=True)
    record_type = Column(String(30), nullable=True)
    key_tag = Column(Integer, nullable=True)

    log_record = relationship("LogRecord", back_populates="dnssec_detail")

    def __repr__(self):
        return f"<DnssecDetail(detail_id={self.detail_id}, query='{self.query_name}', record_type='{self.record_type}', key_tag={self.key_tag})>"


class FtpDetail(Base, BaseModelMixin):
    __tablename__ = "ftp_details"

    detail_id = Column(Integer, primary_key=True, autoincrement=True)
    log_id = Column(Integer, ForeignKey("log_records.log_id", ondelete="CASCADE"), unique=True, nullable=False)
    command = Column(String(50), nullable=True)
    reply_code = Column(Integer, nullable=True)
    username = Column(String(100), nullable=True)
    file_name = Column(String(255), nullable=True)
    transfer_mode = Column(String(20), nullable=True)
    transfer_status = Column(String(50), nullable=True)

    log_record = relationship("LogRecord", back_populates="ftp_detail")

    def __repr__(self):
        return f"<FtpDetail(detail_id={self.detail_id}, command='{self.command}', reply_code={self.reply_code}, file='{self.file_name}')>"


class HttpDetail(Base, BaseModelMixin):
    __tablename__ = "http_details"

    detail_id = Column(Integer, primary_key=True, autoincrement=True)
    log_id = Column(Integer, ForeignKey("log_records.log_id", ondelete="CASCADE"), unique=True, nullable=False)
    method = Column(String(15), nullable=True)
    host = Column(String(255), nullable=True)
    uri = Column(Text, nullable=True)
    status_code = Column(Integer, nullable=True)
    user_agent = Column(String(255), nullable=True)
    http_version = Column(String(20), nullable=True)

    log_record = relationship("LogRecord", back_populates="http_detail")

    def __repr__(self):
        return f"<HttpDetail(detail_id={self.detail_id}, {self.method} {self.host} -> status={self.status_code})>"


class SmtpDetail(Base, BaseModelMixin):
    __tablename__ = "smtp_details"

    detail_id = Column(Integer, primary_key=True, autoincrement=True)
    log_id = Column(Integer, ForeignKey("log_records.log_id", ondelete="CASCADE"), unique=True, nullable=False)
    command = Column(String(50), nullable=True)
    mail_from = Column(String(255), nullable=True)
    rcpt_to = Column(String(255), nullable=True)
    reply_code = Column(Integer, nullable=True)
    reply_message = Column(Text, nullable=True)
    tls_status = Column(String(30), nullable=True)

    log_record = relationship("LogRecord", back_populates="smtp_detail")

    def __repr__(self):
        return f"<SmtpDetail(detail_id={self.detail_id}, command='{self.command}', reply_code={self.reply_code}, rcpt='{self.rcpt_to}')>"


class SnmpDetail(Base, BaseModelMixin):
    __tablename__ = "snmp_details"

    detail_id = Column(Integer, primary_key=True, autoincrement=True)
    log_id = Column(Integer, ForeignKey("log_records.log_id", ondelete="CASCADE"), unique=True, nullable=False)
    version = Column(String(20), nullable=True)
    message_type = Column(String(50), nullable=True)
    request_id = Column(BigInteger, nullable=True)
    error_status = Column(String(50), nullable=True)
    error_index = Column(Integer, nullable=True)
    variable_binding_count = Column(Integer, nullable=True)

    log_record = relationship("LogRecord", back_populates="snmp_detail")

    def __repr__(self):
        return f"<SnmpDetail(detail_id={self.detail_id}, version='{self.version}', type='{self.message_type}', err='{self.error_status}')>"
