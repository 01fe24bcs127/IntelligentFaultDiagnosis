const {
  FaultRuleRepository,
  DiagnosisRepository,
  EvidenceRepository
} = require('../repositories');
const { ValidationException, NotFoundException } = require('../exceptions');

class FaultDiagnosisService {
  /**
   * Invoked by E4 (Protocol Fault Analysis Engine):
   * Retrieves active detection rules.
   */
  async getRules(protocolName = null) {
    return FaultRuleRepository.listFaultRules(protocolName);
  }

  async addRule(ruleData) {
    const rule_name = ruleData.rule_name || ruleData.alert_name;
    const condition = ruleData.condition || ruleData.trigger_condition;
    if (!ruleData.protocol_id || !rule_name || !condition) {
      throw new ValidationException('protocol_id, rule_name (or alert_name), and condition are required');
    }
    return FaultRuleRepository.insertFaultRule(ruleData);
  }

  /**
   * Invoked by E4:
   * Submits diagnosis results and associated evidence records.
   */
  async submitDiagnosis(diagnosisData) {
    const {
      rule_id,
      fault_name,
      fault_category,
      severity,
      description,
      diagnosis_reason,
      evidences = [],
      status
    } = diagnosisData;

    const actualFaultName = fault_name || fault_category;
    if (!rule_id || !actualFaultName || !severity) {
      throw new ValidationException('rule_id, fault_name (or fault_category), and severity are required for a diagnosis');
    }

    const diag = await DiagnosisRepository.insertDiagnosis({
      rule_id,
      fault_name: actualFaultName,
      description: description || diagnosis_reason || '',
      severity,
      status: status || 'ACTIVE'
    });

    const savedEvidences = [];
    if (Array.isArray(evidences)) {
      for (const ev of evidences) {
        const evidenceDoc = await EvidenceRepository.insertEvidence({
          diagnosis_id: diag.diagnosis_id,
          log_id: ev.log_id || null, // FK reference to LOG_RECORD.log_id
          evidence_description: ev.evidence_description || ev.description || ev.details || ev.evidence_details || ''
        });
        savedEvidences.push(evidenceDoc);
      }
    }

    return {
      ...diag,
      evidences: savedEvidences
    };
  }
}

module.exports = new FaultDiagnosisService();
