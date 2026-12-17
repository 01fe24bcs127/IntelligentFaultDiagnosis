const {
  DhcpDetail,
  DnsDetail,
  DnssecDetail,
  FtpDetail,
  HttpDetail,
  SmtpDetail,
  SnmpDetail
} = require('../models');

const MODEL_MAP = {
  DHCP: DhcpDetail,
  DNS: DnsDetail,
  DNSSEC: DnssecDetail,
  FTP: FtpDetail,
  HTTP: HttpDetail,
  SMTP: SmtpDetail,
  SNMP: SnmpDetail
};

class ProtocolDetailRepository {
  /**
   * Operation 6: Insert protocol-specific detail records.
   * Uses log_id as PK and FK to LOG_RECORD.log_id (1:0..1 cardinality).
   */
  async insertProtocolDetail(protocolName, logId, detailData) {
    const protoKey = protocolName.toUpperCase();
    const Model = MODEL_MAP[protoKey];
    if (!Model) {
      throw new Error(`Unsupported protocol detail: ${protocolName}`);
    }

    const doc = new Model({
      log_id: logId,
      ...detailData
    });
    await doc.save();
    return doc.toObject();
  }

  async findByLogId(protocolName, logId) {
    const protoKey = protocolName.toUpperCase();
    const Model = MODEL_MAP[protoKey];
    if (!Model) return null;
    return Model.findOne({ log_id: logId }).lean();
  }
}

module.exports = new ProtocolDetailRepository();
