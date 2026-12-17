
const mongoose = require('mongoose');

const dnsDetailSchema = new mongoose.Schema(
  {
    // Existing primary key
    log_id: {
      type: Number,
      required: true,
      unique: true,
      index: true
    },

    // DNS transaction information
    transaction_id: { type: String },
    query_name: { type: String },
    query_type: { type: String },
    response_code: { type: String },

    // Additional DNS query information
    query_class: { type: Number },
    query_class_name: { type: String },
    query_type_code: { type: Number },
    rtt: { type: Number },

    // DNS response information
    answer_count: { type: Number, default: 0 },
    answers: [{ type: String }],
    ttls: [{ type: Number }],

    // DNS flags
    is_response: { type: Boolean, default: false },
    authoritative_answer: { type: Boolean },
    truncated: { type: Boolean },
    recursion_requested: { type: Boolean, default: false },
    recursion_available: { type: Boolean },
    z: { type: Number },
    rejected: { type: Boolean, default: false },

    // Existing packet information
    frame_length: { type: Number },
    udp_length: { type: Number }
  },
  {
    collection: 'dns_details',
    versionKey: false
  }
);

// Virtual alias for detail_id
dnsDetailSchema.virtual('detail_id')
  .get(function() {
    return this.log_id;
  })
  .set(function(v) {
    this.log_id = v;
  });

module.exports = mongoose.model('DnsDetail', dnsDetailSchema);
