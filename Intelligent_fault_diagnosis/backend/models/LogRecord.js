const mongoose = require('mongoose');

const logRecordSchema = new mongoose.Schema(
  {
    log_id: { type: Number, required: true, unique: true, index: true },
    file_id: { type: Number, required: true, index: true },
    protocol_id: { type: Number, required: true, index: true },
    timestamp: { type: Date, required: true, index: true },
    log_data: { type: String, required: true },
    event_type: { type: String, index: true }
  },
  { collection: 'log_records', versionKey: false }
);

module.exports = mongoose.model('LogRecord', logRecordSchema);
