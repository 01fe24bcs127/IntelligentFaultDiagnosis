const mongoose = require('mongoose');

const connectionDetailSchema = new mongoose.Schema(
  {
    connection_id: { type: Number, required: true, unique: true, index: true },
    detail_id: { type: Number }, // Retained for backward compatibility
    log_id: { type: Number, required: true, unique: true, index: true }, // Enforces 1:0..1 relationship
    source_ip: { type: String, required: true, index: true },
    source_port: { type: Number, required: true },
    destination_ip: { type: String, required: true, index: true },
    destination_port: { type: Number, required: true },
    transport_protocol: { type: String, required: true }
  },
  { collection: 'connection_details', versionKey: false }
);

module.exports = mongoose.model('ConnectionDetail', connectionDetailSchema);
