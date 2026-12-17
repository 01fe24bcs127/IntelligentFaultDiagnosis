const { CaptureService } = require('../services');

class CaptureController {
  async register(req, res, next) {
    try {
      const file = await CaptureService.registerCaptureFile(req.body);
      res.status(201).json({ success: true, data: file });
    } catch (err) {
      next(err);
    }
  }

  async getById(req, res, next) {
    try {
      const file = await CaptureService.getFile(parseInt(req.params.id, 10));
      res.json({ success: true, data: file });
    } catch (err) {
      next(err);
    }
  }

  async list(req, res, next) {
    try {
      const userId = req.query.user_id ? parseInt(req.query.user_id, 10) : null;
      const limit = parseInt(req.query.limit || '50', 10);
      const offset = parseInt(req.query.offset || '0', 10);
      const files = await CaptureService.listFiles(userId, limit, offset);
      res.json({ success: true, count: files.length, data: files });
    } catch (err) {
      next(err);
    }
  }

  async updateStatus(req, res, next) {
    try {
      const { status } = req.body;
      const file = await CaptureService.updateStatus(parseInt(req.params.id, 10), status);
      res.json({ success: true, data: file });
    } catch (err) {
      next(err);
    }
  }
}

module.exports = new CaptureController();
