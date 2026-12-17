const { LogIngestionService, DashboardService } = require('../services');
const { LogRecordRepository } = require('../repositories');
const { NotFoundException } = require('../exceptions');

class LogController {
  async ingest(req, res, next) {
    try {
      const result = await LogIngestionService.ingestCompleteLogEntry(req.body);
      res.status(201).json({ success: true, data: result });
    } catch (err) {
      next(err);
    }
  }

  async getById(req, res, next) {
    try {
      const logId = parseInt(req.params.id, 10);
      const log = await LogRecordRepository.getLogRecordById(logId, true);
      if (!log) {
        throw new NotFoundException(`Log record #${logId} not found`);
      }
      res.json({ success: true, data: log });
    } catch (err) {
      next(err);
    }
  }

  async search(req, res, next) {
    try {
      const filters = {
        protocol_name: req.query.protocol,
        source_ip: req.query.source_ip,
        destination_ip: req.query.dest_ip,
        start_time: req.query.start_time,
        end_time: req.query.end_time,
        event_type: req.query.event_type,
        file_id: req.query.file_id ? parseInt(req.query.file_id, 10) : undefined,
        limit: parseInt(req.query.limit || '100', 10),
        offset: parseInt(req.query.offset || '0', 10)
      };
      const logs = await DashboardService.searchLogs(filters);
      res.json({ success: true, count: logs.length, data: logs });
    } catch (err) {
      next(err);
    }
  }
}

module.exports = new LogController();
