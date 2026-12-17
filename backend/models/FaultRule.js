
const mongoose = require('mongoose');

const faultRuleSchema = new mongoose.Schema(
  {
    rule_id: {
      type: Number,
      required: true,
      unique: true,
      index: true
    },

    catalogue_fault_id: {
      type: String,
      unique: true,
      sparse: true,
      index: true
    },

    protocol_id: {
      type: Number,
      required: true,
      index: true
    },

    rule_name: {
      type: String,
      required: true
    },

    condition: {
      type: String,
      required: true
    },

    threshold_condition: {
      type: String,
      default: ''
    },

    log_source_fields: {
      type: String,
      default: ''
    },

    description: {
      type: String,
      default: ''
    },

    priority: {
      type: String,
      default: 'MEDIUM',
      index: true
    },

    alert_template: {
      type: String,
      default: ''
    },

    evidence_in_uploaded_logs: {
      type: String,
      default: ''
    },

    present_in_logs: {
      type: String,
      default: ''
    }
  },
  {
    collection: 'fault_rules',
    versionKey: false
  }
);

faultRuleSchema.virtual('alert_name')
  .get(function () {
    return this.rule_name;
  })
  .set(function (value) {
    this.rule_name = value;
  });

faultRuleSchema.virtual('trigger_condition')
  .get(function () {
    return this.condition;
  })
  .set(function (value) {
    this.condition = value;
  });

faultRuleSchema.virtual('indication')
  .get(function () {
    return this.description;
  })
  .set(function (value) {
    this.description = value;
  });

module.exports = mongoose.model('FaultRule', faultRuleSchema);
