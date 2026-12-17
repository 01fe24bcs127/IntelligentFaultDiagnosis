const BaseRepository = require('./BaseRepository');
const { PerformanceMetric, getNextSequence } = require('../models');

class MetricRepository extends BaseRepository {
  constructor() {
    super(PerformanceMetric);
  }

  /**
   * Operation 7: Insert performance metrics.
   */
  async insertMetric(metricData) {
    const metric_id = await getNextSequence('metric_id');
    const doc = new PerformanceMetric({
      metric_id,
      log_id: metricData.log_id || null,
      file_id: metricData.file_id || null,
      metric_name: metricData.metric_name || metricData.name,
      metric_value: metricData.metric_value !== undefined ? metricData.metric_value : metricData.value,
      unit: metricData.unit || metricData.metric_unit || '',
      calculated_time: metricData.calculated_time || metricData.calculated_at || new Date()
    });
    await doc.save();
    return doc.toObject();
  }

  async findByLogId(log_id) {
    return this.find({ log_id });
  }

  async findByFileId(file_id) {
    return this.find({ file_id });
  }

  async getMetricsSummary(metricName = null) {
    const match = metricName ? { metric_name: metricName } : {};
    return this.model.aggregate([
      { $match: match },
      {
        $group: {
          _id: { name: '$metric_name', unit: '$unit' },
          count: { $sum: 1 },
          avg: { $avg: '$metric_value' },
          min: { $min: '$metric_value' },
          max: { $max: '$metric_value' }
        }
      },
      {
        $project: {
          _id: 0,
          metric_name: '$_id.name',
          unit: '$_id.unit',
          sample_count: '$count',
          average: { $round: ['$avg', 2] },
          minimum: '$min',
          maximum: '$max'
        }
      }
    ]);
  }
}

module.exports = new MetricRepository();
