const mongoose = require('mongoose');

const smtpDetailSchema = new mongoose.Schema(
  {
    log_id: { type: Number, required: true, unique: true, index: true }, // PK and FK to LOG_RECORD.log_id
    smtp_version: { type: String, default: 'SMTP' },
    message_type: { type: String },
    request_id: { type: mongoose.Schema.Types.Mixed },
    error_status: { type: String, default: 'SUCCESS' },
    command: { type: String },
    mail_from: { type: String },
    rcpt_to: { type: String },
    reply_code: { type: Number },
    reply_message: { type: String },
    tls_status: { type: String, default: 'NONE' },
    tcp_flags: { type: String },
    seq_number: { type: Number },
    ack_number: { type: Number },
    payload_size: { type: Number, default: 0 },
    frame_length: { type: Number }
  },
  { collection: 'smtp_details', versionKey: false }
);

// Virtual alias for detail_id
smtpDetailSchema.virtual('detail_id')
  .get(function() { return this.log_id; })
  .set(function(v) { this.log_id = v; });

module.exports = mongoose.model('SmtpDetail', smtpDetailSchema);
