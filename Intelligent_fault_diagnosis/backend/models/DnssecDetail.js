const mongoose = require('mongoose');

const dnssecDetailSchema = new mongoose.Schema(
  {
    log_id: { type: Number, required: true, unique: true, index: true }, // PK and FK to LOG_RECORD.log_id
    query_name: { type: String },
    record_type: { type: String, required: true },
    key_tag: { type: Number },
    algorithm: { type: String },
    digest_type: { type: String },
    is_response: { type: Boolean, default: false },
    frame_length: { type: Number },
    udp_length: { type: Number }
  },
  { collection: 'dnssec_details', versionKey: false }
);

// Virtual alias for detail_id
dnssecDetailSchema.virtual('detail_id')
  .get(function() { return this.log_id; })
  .set(function(v) { this.log_id = v; });

module.exports = mongoose.model('DnssecDetail', dnssecDetailSchema);
