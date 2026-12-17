const mongoose = require('mongoose');

const diagnosisEvidenceSchema = new mongoose.Schema(
  {
    evidence_id: { type: Number, required: true, unique: true, index: true },
    diagnosis_id: { type: Number, required: true, index: true },
    log_id: { type: Number, index: true }, // Explicit foreign reference to LOG_RECORD.log_id
    evidence_description: { type: String, required: true }
  },
  { collection: 'diagnosis_evidences', versionKey: false }
);

// Virtual aliases for compatibility with evidence_type and evidence_details
diagnosisEvidenceSchema.virtual('evidence_type')
  .get(function() { return 'LOG_EVIDENCE'; })
  .set(function(v) { /* no-op */ });

diagnosisEvidenceSchema.virtual('evidence_details')
  .get(function() { return this.evidence_description; })
  .set(function(v) { this.evidence_description = v; });

module.exports = mongoose.model('DiagnosisEvidence', diagnosisEvidenceSchema);
