const BaseRepository = require('./BaseRepository');
const { FaultRule, Protocol, getNextSequence } = require('../models');

class FaultRuleRepository extends BaseRepository {
  constructor() {
    super(FaultRule);
  }

  /**
   * Operation 8 (Insert): Insert fault rules.
   */
  async insertFaultRule(ruleData) {
    const rule_id = await getNextSequence('rule_id');
    const doc = new FaultRule({
      rule_id,
      protocol_id: ruleData.protocol_id,
      rule_name: ruleData.rule_name || ruleData.alert_name,
      condition: ruleData.condition || ruleData.trigger_condition,
      description: ruleData.description || ruleData.indication || '',
      priority: ruleData.priority || 'MEDIUM'
    });
    await doc.save();
    return doc.toObject();
  }

  /**
   * Operation 8 (Retrieve): Retrieve fault rules.
   */
  async getRuleById(rule_id) {
    const rule = await this.findOne({ rule_id });
    if (rule) {
      rule.protocol = await Protocol.findOne({ protocol_id: rule.protocol_id }).lean();
    }
    return rule;
  }

  async listFaultRules(protocolName = null) {
    let query = {};
    if (protocolName) {
      const proto = await Protocol.findOne({ protocol_name: protocolName.toUpperCase() }).lean();
      if (proto) {
        query.protocol_id = proto.protocol_id;
      } else {
        return [];
      }
    }
    const rules = await this.find(query, { rule_id: 1 }, 0, 100);
    for (const r of rules) {
      r.protocol = await Protocol.findOne({ protocol_id: r.protocol_id }).lean();
    }
    return rules;
  }
}

module.exports = new FaultRuleRepository();
