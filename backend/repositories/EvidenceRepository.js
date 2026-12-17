const BaseRepository = require('./BaseRepository');
const { DiagnosisEvidence, getNextSequence } = require('../models');

class EvidenceRepository extends BaseRepository {
  constructor() {
    super(DiagnosisEvidence);
  }

  /**
   * Operation 10: Insert diagnosis evidence.
   * Directly links diagnosis_id (FK) and log_id (FK) with evidence_description.
   */
  async insertEvidence(evidenceData) {
    const evidence_id = await getNextSequence('evidence_id');
    const doc = new DiagnosisEvidence({
      evidence_id,
      diagnosis_id: evidenceData.diagnosis_id,
      log_id: evidenceData.log_id || null,
      evidence_description: evidenceData.evidence_description || evidenceData.evidence_details || evidenceData.details || ''
    });
    await doc.save();
    return doc.toObject();
  }

  async findByDiagnosisId(diagnosis_id) {
    return this.find({ diagnosis_id });
  }

  async findByLogId(log_id) {
    return this.find({ log_id });
  }
}

module.exports = new EvidenceRepository();
