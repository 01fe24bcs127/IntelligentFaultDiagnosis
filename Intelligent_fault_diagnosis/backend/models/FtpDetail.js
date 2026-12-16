const mongoose = require('mongoose');

const ftpDetailSchema = new mongoose.Schema(
  {
    log_id: { type: Number, required: true, unique: true, index: true }, // PK and FK to LOG_RECORD.log_id
    command: { type: String },
    reply_code: { type: Number },
    username: { type: String },
    file_name: { type: String },
    transfer_mode: { type: String, default: 'PASSIVE' },
    transfer_status: { type: String, default: 'COMPLETED' },
    tcp_flags: { type: String },
    seq_number: { type: Number },
    ack_number: { type: Number },
    payload_size: { type: Number, default: 0 },
    frame_length: { type: Number }
  },
  { collection: 'ftp_details', versionKey: false }
);

// Virtual alias for detail_id
ftpDetailSchema.virtual('detail_id')
  .get(function() { return this.log_id; })
  .set(function(v) { this.log_id = v; });

module.exports = mongoose.model('FtpDetail', ftpDetailSchema);
