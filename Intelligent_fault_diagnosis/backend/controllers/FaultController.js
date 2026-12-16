const { FaultDiagnosisService } = require('../services');

class FaultController {
  async getRules(req, res, next) {
    try {
      const protocol = req.query.protocol || null;
      const rules = await FaultDiagnosisService.getRules(protocol);
      res.json({ success: true, count: rules.length, data: rules });
    } catch (err) {
      next(err);
    }
  }

  async addRule(req, res, next) {
    try {
      const rule = await FaultDiagnosisService.addRule(req.body);
      res.status(201).json({ success: true, data: rule });
    } catch (err) {
      next(err);
    }
  }

  async submitDiagnosis(req, res, next) {
    try {
      const diagnosis = await FaultDiagnosisService.submitDiagnosis(req.body);
      res.status(201).json({ success: true, data: diagnosis });
    } catch (err) {
      next(err);
    }
  }

  async getDiagnosisById(req, res, next) {
    try {
      const diagId = parseInt(req.params.id, 10);
      const diagnosis = await FaultDiagnosisService.getDiagnosis(diagId);
      res.json({ success: true, data: diagnosis });
    } catch (err) {
      next(err);
    }
  }

  async listDiagnoses(req, res, next) {
    try {
      const filters = {
        status: req.query.status,
        severity: req.query.severity,
        limit: parseInt(req.query.limit || '50', 10),
        offset: parseInt(req.query.offset || '0', 10)
      };
      const list = await FaultDiagnosisService.listDiagnoses(filters);
      res.json({ success: true, count: list.length, data: list });
    } catch (err) {
      next(err);
    }
  }
}

module.exports = new FaultController();
