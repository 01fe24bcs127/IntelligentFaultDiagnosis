const BaseRepository = require('./BaseRepository');
const { FaultDiagnosis, FaultRule, DiagnosisEvidence, getNextSequence } = require('../models');

class DiagnosisRepository extends BaseRepository {
  constructor() {
    super(FaultDiagnosis);
  }

  /**
   * Operation 9: Insert diagnosis results.
   */
  async insertDiagnosis(diagData) {
    const diagnosis_id = await getNextSequence('diagnosis_id');
    const doc = new FaultDiagnosis({
      diagnosis_id,
      rule_id: diagData.rule_id,
      fault_name: diagData.fault_name || diagData.fault_category,
      description: diagData.description || diagData.diagnosis_reason || '',
      severity: diagData.severity,
      diagnosis_time: diagData.diagnosis_time || new Date(),
      status: diagData.status || 'ACTIVE'
    });
    await doc.save();
    return doc.toObject();
  }

  /**
   * Operation 13: Retrieve diagnosis information with rule and evidence.
   */
  async getDiagnosisById(diagnosis_id) {
    const diag = await this.findOne({ diagnosis_id });
    if (!diag) return null;
    diag.rule = await FaultRule.findOne({ rule_id: diag.rule_id }).lean();
    diag.evidences = await DiagnosisEvidence.find({ diagnosis_id }).lean();
    return diag;
  }

  async listDiagnoses(filters = {}) {
    const { status, severity, limit = 50, offset = 0 } = filters;
    const query = {};
    if (status) query.status = status;
    if (severity) query.severity = severity;

    const diagnoses = await this.find(query, { diagnosis_time: -1 }, offset, limit);
    for (const d of diagnoses) {
      d.rule = await FaultRule.findOne({ rule_id: d.rule_id }).lean();
      d.evidences = await DiagnosisEvidence.find({ diagnosis_id: d.diagnosis_id }).lean();
    }
    return diagnoses;
  }
}

module.exports = new DiagnosisRepository();
