const mongoose = require('mongoose');

const captureFileSchema = new mongoose.Schema(
  {
    file_id: { type: Number, required: true, unique: true, index: true },
    user_id: { type: Number, required: true, index: true },
    file_name: { type: String, required: true },
    file_type: { type: String, required: true, default: 'pcap' },
    file_size: { type: Number, default: 0 },
    upload_time: { type: Date, default: Date.now, index: true },
    processing_status: { type: String, default: 'PROCESSED', index: true },
    detected_protocol: { type: String, default: 'Unknown' },
    detected_fault: { type: String, default: 'Pending Analysis' },
    fault_severity: { type: String, default: 'NONE' },
    diagnostic_reason: { type: String, default: '' },
    file_path: { type: String, default: '' },
    upload_source: { type: String, default: 'SEED', index: true },
    processed_time: { type: Date, default: null },
    record_count: { type: Number, default: 0 }
  },
  { collection: 'capture_files', versionKey: false }
);

module.exports = mongoose.model('CaptureFile', captureFileSchema);
