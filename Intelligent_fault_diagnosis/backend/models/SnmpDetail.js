const mongoose = require('mongoose');

const snmpDetailSchema = new mongoose.Schema(
  {
    log_id: { type: Number, required: true, unique: true, index: true }, // PK and FK to LOG_RECORD.log_id
    snmp_version: { type: String, default: 'v2c' },
    community: { type: String, default: 'public' },
    pdu_type: { type: String, default: 'GetRequest' },
    request_id: { type: Number },
    error_status: { type: String, default: 'noError' },
    error_index: { type: Number, default: 0 },
    variable_binding_count: { type: Number, default: 1 },
    frame_length: { type: Number },
    udp_length: { type: Number }
  },
  { collection: 'snmp_details', versionKey: false }
);

// Virtual alias for version & message_type
snmpDetailSchema.virtual('version')
  .get(function() { return this.snmp_version; })
  .set(function(v) { this.snmp_version = v; });

snmpDetailSchema.virtual('message_type')
  .get(function() { return this.pdu_type; })
  .set(function(v) { this.pdu_type = v; });

// Virtual alias for detail_id
snmpDetailSchema.virtual('detail_id')
  .get(function() { return this.log_id; })
  .set(function(v) { this.log_id = v; });

module.exports = mongoose.model('SnmpDetail', snmpDetailSchema);
