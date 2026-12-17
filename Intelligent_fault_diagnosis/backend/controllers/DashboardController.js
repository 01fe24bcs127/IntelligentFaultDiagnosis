const fs = require('fs');
const path = require('path');
const { DashboardService, CaptureService } = require('../services');
const { ensureCountersSynced } = require('../services/LogAnalysisPipelineService');
const { taskQueue } = require('../services/e3/e3TaskQueue');
const { taskStatusManager, TASK_STATES } = require('../services/e3/e3TaskStatus');
const { threadPool } = require('../services/e3/e3ThreadPool');
const { getNextSequence } = require('../models');
const { verifyToken } = require('../utils/authUtil');

const UPLOADS_DIR = path.resolve(__dirname, '../uploads');

function extractUserId(req) {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const result = verifyToken(authHeader.split(' ')[1]);
    if (result.valid && result.payload && result.payload.user_id) {
      return result.payload.user_id;
    }
  }
  return 1;
}

class DashboardController {
  async getSummary(req, res, next) {
    try {
      const summary = await DashboardService.getDashboardData();
      res.json({ success: true, data: summary });
    } catch (err) {
      next(err);
    }
  }

  async getOverview(req, res, next) {
    try {
      const limit = Math.min(100, Math.max(1, parseInt(req.query.limit || '50', 10)));
      const overview = await DashboardService.getDashboardOverview(limit);
      res.json({ success: true, data: overview });
    } catch (err) {
      next(err);
    }
  }

  async uploadLogs(req, res, next) {
    try {
      const incoming = Array.isArray(req.body.files)
        ? req.body.files
        : req.body.fileName
          ? [req.body]
          : [];

      if (incoming.length === 0) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'NO_FILES',
            message: 'At least one .log file is required.'
          }
        });
      }

      const invalid = incoming.filter(
        (f) => !f.fileName || !String(f.fileName).toLowerCase().endsWith('.log')
      );
      if (invalid.length > 0) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'UNSUPPORTED_FILE_TYPE',
            message: 'Only .log files are supported.'
          }
        });
      }

      if (!fs.existsSync(UPLOADS_DIR)) {
        fs.mkdirSync(UPLOADS_DIR, { recursive: true });
      }

      await ensureCountersSynced();
      const userId = extractUserId(req);
      const uploadedItems = [];

      for (const fileObj of incoming) {
        const originalName = path.basename(String(fileObj.fileName));
        const safeName = originalName.replace(/[^a-zA-Z0-9._-]/g, '_');
        const storedPath = path.join(UPLOADS_DIR, `${Date.now()}_${Math.random().toString(36).slice(2, 7)}_${safeName}`);
        const content = typeof fileObj.content === 'string' ? fileObj.content : '';
        const fileSize = Number(fileObj.fileSize) || Buffer.byteLength(content, 'utf8');

        fs.writeFileSync(storedPath, content, 'utf8');

        const captureFile = await CaptureService.registerCaptureFile({
          user_id: userId,
          file_name: originalName,
          file_type: 'log',
          file_size: fileSize,
          upload_time: new Date(),
          processing_status: 'UPLOADED',
          detected_protocol: 'Detecting...',
          detected_fault: 'Pending Analysis',
          fault_severity: 'NONE',
          file_path: storedPath,
          upload_source: 'DASHBOARD'
        });

        let seqNum;
        try {
          seqNum = await getNextSequence('e3_task_id');
        } catch (e) {
          seqNum = Date.now();
        }
        const taskId = `TASK-${seqNum}`;

        await taskStatusManager.createTask(taskId, {
          fileName: originalName,
          filePath: storedPath,
          fileSize,
          captureFileId: captureFile.file_id,
          userId
        });

        await taskStatusManager.updateState(taskId, TASK_STATES.READY, {
          note: 'Dashboard upload queued for analysis'
        });

        const taskObj = taskStatusManager.getTask(taskId);
        await taskQueue.enqueue(taskObj);
        threadPool.scheduleNext();

        uploadedItems.push({
          file_id: captureFile.file_id,
          taskId,
          upload_time: captureFile.upload_time,
          protocol: 'Detecting...',
          fault: 'Pending Analysis',
          severity: 'NONE',
          status: 'Uploaded',
          raw_status: 'UPLOADED',
          source: originalName
        });
      }

      return res.status(202).json({
        success: true,
        message: 'Log file(s) uploaded and queued for fault diagnosis.',
        data: {
          uploadedFiles: uploadedItems
        }
      });
    } catch (err) {
      next(err);
    }
  }
}

module.exports = new DashboardController();