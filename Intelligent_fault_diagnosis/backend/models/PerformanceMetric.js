const mongoose = require('mongoose');

const performanceMetricSchema = new mongoose.Schema(
  {
    metric_id: { type: Number, required: true, unique: true, index: true },
    log_id: { type: Number, index: true },
    file_id: { type: Number, index: true },
    metric_name: { type: String, required: true, index: true },
    metric_value: { type: Number, required: true },
    unit: { type: String, default: '' },
    calculated_time: { type: Date, default: Date.now, index: true }
  },
  { collection: 'performance_metrics', versionKey: false }
);

// Virtual aliases for compatibility
performanceMetricSchema.virtual('metric_unit')
  .get(function() { return this.unit; })
  .set(function(v) { this.unit = v; });

performanceMetricSchema.virtual('calculated_at')
  .get(function() { return this.calculated_time; })
  .set(function(v) { this.calculated_time = v; });

module.exports = mongoose.model('PerformanceMetric', performanceMetricSchema);
