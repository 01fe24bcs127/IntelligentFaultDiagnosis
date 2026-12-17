const mongoose = require('mongoose');

const dhcpDetailSchema = new mongoose.Schema(
  {
    log_id: { type: Number, required: true, unique: true, index: true }, // PK and FK to LOG_RECORD.log_id
    transaction_id: { type: String },
    message_type: { type: String },
    client_mac: { type: String },
    server_mac: { type: String },
    client_address: { type: String },
    server_addr: { type: String },
    requested_ip: { type: String },
    assigned_ip: { type: String },
    lease_time: { type: Number },
    frame_length: { type: Number },
    udp_length: { type: Number }
  },
  { collection: 'dhcp_details', versionKey: false }
);

// Virtual alias for client_addr
dhcpDetailSchema.virtual('client_addr')
  .get(function() { return this.client_address; })
  .set(function(v) { this.client_address = v; });

// Virtual alias for detail_id
dhcpDetailSchema.virtual('detail_id')
  .get(function() { return this.log_id; })
  .set(function(v) { this.log_id = v; });

module.exports = mongoose.model('DhcpDetail', dhcpDetailSchema);
