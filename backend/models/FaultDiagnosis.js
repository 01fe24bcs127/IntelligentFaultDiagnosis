const mongoose = require('mongoose');

const faultDiagnosisSchema = new mongoose.Schema(
  {
    diagnosis_id: { type: Number, required: true, unique: true, index: true },
    file_id: { type: Number, index: true },
    rule_id: { type: Number, required: true, index: true },
    protocol_name: { type: String, default: '' },
    fault_name: { type: String, required: true, index: true },
    description: { type: String, default: '' },
    severity: { type: String, required: true, index: true },
    source_ip: { type: String, default: '' },
    destination_ip: { type: String, default: '' },
    remediation: { type: String, default: '' },
    confidence_score: { type: Number, default: 0.9 },
    diagnosis_time: { type: Date, default: Date.now, index: true },
    status: { type: String, default: 'ACTIVE', index: true }
  },
  { collection: 'fault_diagnoses', versionKey: false }
);

// Virtual aliases for compatibility with fault_category and diagnosis_reason
faultDiagnosisSchema.virtual('fault_category')
  .get(function() { return this.fault_name; })
  .set(function(v) { this.fault_name = v; });

faultDiagnosisSchema.virtual('diagnosis_reason')
  .get(function() { return this.description; })
  .set(function(v) { this.description = v; });

module.exports = mongoose.model('FaultDiagnosis', faultDiagnosisSchema);
