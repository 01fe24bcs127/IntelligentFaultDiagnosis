const mongoose = require('mongoose');

const httpDetailSchema = new mongoose.Schema(
  {
    log_id: { type: Number, required: true, unique: true, index: true }, // PK and FK to LOG_RECORD.log_id
    method: { type: String },
    host: { type: String },
    uri: { type: String },
    status_code: { type: Number },
    user_agent: { type: String },
    http_version: { type: String, default: 'HTTP/1.1' },
    tcp_flags: { type: String },
    seq_number: { type: Number },
    ack_number: { type: Number },
    payload_size: { type: Number, default: 0 },
    frame_length: { type: Number }
  },
  { collection: 'http_details', versionKey: false }
);

// Virtual alias for detail_id
httpDetailSchema.virtual('detail_id')
  .get(function() { return this.log_id; })
  .set(function(v) { this.log_id = v; });

module.exports = mongoose.model('HttpDetail', httpDetailSchema);
