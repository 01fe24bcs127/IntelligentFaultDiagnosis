const mongoose = require('mongoose');

const protocolSchema = new mongoose.Schema(
  {
    protocol_id: { type: Number, required: true, unique: true, index: true },
    protocol_name: { type: String, required: true, unique: true, uppercase: true, trim: true, index: true },
    description: { type: String }
  },
  { collection: 'protocols', versionKey: false }
);

module.exports = mongoose.model('Protocol', protocolSchema);
