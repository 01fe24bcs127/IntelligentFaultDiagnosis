/**
 * Engine E3: Task Controller (Module 1 - Request Handler)
 * Receives processing requests from Engine E5, validates file details,
 * creates tasks, adds them to the FIFO Ready Queue, and triggers scheduling.
 * Provides task polling endpoints for Engine E5.
 */
const fs = require('fs');
const path = require('path');
const { taskQueue } = require('../services/e3/e3TaskQueue');
const { taskStatusManager, TASK_STATES } = require('../services/e3/e3TaskStatus');
const { threadPool } = require('../services/e3/e3ThreadPool');
const { getNextSequence, CaptureFile } = require('../models');

const E3TaskController = {
  /**
   * Submit processing request, receive task ID
   * POST /api/e3/tasks
   */
  async submitTask(req, res, next) {
    try {
      const { fileName, filePath, fileSize, fileContent } = req.body;
      let captureFileId = req.body.captureFileId || req.body.fileId || req.body.file_id;

      if (!filePath && !fileName && !fileContent) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'VALIDATION_ERROR',
            message: 'A valid filePath, fileName, or fileContent is required.'
          }
        });
      }

      let resolvedPath = filePath ? path.resolve(filePath) : '';

      // If raw file content was uploaded directly from browser
      if (fileContent) {
        const uploadDir = path.resolve(__dirname, '../data/uploads');
        if (!fs.existsSync(uploadDir)) {
          fs.mkdirSync(uploadDir, { recursive: true });
        }
        const safeName = (fileName || 'uploaded_log.log').replace(/[^a-zA-Z0-9._-]/g, '_');
        resolvedPath = path.join(uploadDir, `${Date.now()}_${safeName}`);
        fs.writeFileSync(resolvedPath, fileContent, 'utf8');

        // Create a new CaptureFile entry in MongoDB
        try {
          const nextFileId = await getNextSequence('file_id');
          await CaptureFile.create({
            file_id: nextFileId,
            user_id: req.user ? req.user.user_id : 1,
            file_name: fileName || path.basename(resolvedPath),
            file_type: path.extname(fileName || resolvedPath).replace('.', '') || 'log',
            file_size: fileSize || Buffer.byteLength(fileContent),
            upload_time: new Date(),
            processing_status: 'QUEUED'
          });
          captureFileId = nextFileId;
        } catch (dbErr) {
          console.error('Failed to create CaptureFile record for uploaded file:', dbErr);
        }
      }

      // Check file accessibility if a local filePath is specified
      if (resolvedPath && !fs.existsSync(resolvedPath)) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'FILE_NOT_FOUND',
            message: `The specified capture/log file does not exist at: ${resolvedPath}`
          }
        });
      }

      // If captureFileId is not yet assigned for local/preset file, lookup or create record
      if (!captureFileId && resolvedPath) {
        const baseName = fileName || path.basename(resolvedPath);
        const existing = await CaptureFile.findOne({ file_name: baseName });
        if (existing) {
          captureFileId = existing.file_id;
        } else {
          try {
            const nextFileId = await getNextSequence('file_id');
            await CaptureFile.create({
              file_id: nextFileId,
              user_id: req.user ? req.user.user_id : 1,
              file_name: baseName,
              file_type: path.extname(resolvedPath).replace('.', '') || 'log',
              file_size: fileSize || (fs.existsSync(resolvedPath) ? fs.statSync(resolvedPath).size : 0),
              upload_time: new Date(),
              processing_status: 'QUEUED'
            });
            captureFileId = nextFileId;
          } catch (e) {
            console.error('Failed to create CaptureFile for preset:', e);
          }
        }
      }

      // Check for duplicate active task submission
      if (resolvedPath) {
        const activeTaskId = taskStatusManager.hasActiveTaskForFile(resolvedPath);
        if (activeTaskId) {
          return res.status(409).json({
            success: false,
            error: {
              code: 'DUPLICATE_TASK',
              message: `An active task (${activeTaskId}) is already processing this file.`
            }
          });
        }
      }

      // Check if FIFO queue is full before attempting enqueue
      const isFull = await taskQueue.isFull();
      if (isFull) {
        return res.status(429).json({
          success: false,
          error: {
            code: 'QUEUE_FULL',
            message: 'Concurrent task queue is full. Server busy, please retry in a few moments.'
          }
        });
      }

      // Generate unique sequential Task ID
      let seqNum = 1;
      try {
        seqNum = await getNextSequence('e3_task_id');
      } catch (e) {
        seqNum = Date.now();
      }
      const taskId = `TASK-${seqNum}`;

      // 1. Create Task in Status Manager (State: NEW)
      await taskStatusManager.createTask(taskId, {
        fileName: fileName || (resolvedPath ? path.basename(resolvedPath) : 'unknown'),
        filePath: resolvedPath,
        fileSize: fileSize || (resolvedPath && fs.existsSync(resolvedPath) ? fs.statSync(resolvedPath).size : 0),
        captureFileId: captureFileId || null,
        fileId: captureFileId || null,
        userId: req.user ? req.user.user_id : 1
      });

      // 2. Transition state to READY
      await taskStatusManager.updateState(taskId, TASK_STATES.READY, {
        note: 'Task enqueued to FIFO Ready Queue'
      });

      // 3. Enqueue to FIFO Ready Queue
      const taskObj = taskStatusManager.getTask(taskId);
      let queueInfo;
      try {
        queueInfo = await taskQueue.enqueue(taskObj);
      } catch (qErr) {
        await taskStatusManager.updateState(taskId, TASK_STATES.FAILED, {
          error: { code: qErr.code || 'QUEUE_ERROR', message: qErr.message }
        });
        return res.status(429).json({
          success: false,
          error: {
            code: qErr.code || 'QUEUE_FULL',
            message: qErr.message
          }
        });
      }

      // 4. Trigger Scheduler to assign task to next available worker
      threadPool.scheduleNext();

      return res.status(202).json({
        success: true,
        message: 'Task submitted and scheduled in FIFO Ready Queue.',
        data: {
          taskId,
          fileId: captureFileId || null,
          captureFileId: captureFileId || null,
          status: TASK_STATES.READY,
          queuePosition: queueInfo.position,
          queueCapacity: queueInfo.capacity
        }
      });
    } catch (error) {
      next(error);
    }
  },

  /**
   * Poll task status by task ID
   * GET /api/e3/tasks/:taskId
   */
  async getTaskStatus(req, res, next) {
    try {
      const { taskId } = req.params;
      const task = taskStatusManager.getTask(taskId);

      if (!task) {
        return res.status(404).json({
          success: false,
          error: {
            code: 'TASK_NOT_FOUND',
            message: `Task with ID '${taskId}' was not found.`
          }
        });
      }

      return res.status(200).json({
        success: true,
        data: task
      });
    } catch (error) {
      next(error);
    }
  },

  /**
   * List all tracked processing tasks
   * GET /api/e3/tasks
   */
  async listTasks(req, res, next) {
    try {
      const limit = parseInt(req.query.limit || '50', 10);
      const tasks = taskStatusManager.getAllTasks(limit);

      return res.status(200).json({
        success: true,
        count: tasks.length,
        data: tasks
      });
    } catch (error) {
      next(error);
    }
  },

  /**
   * Get thread pool and queue metrics
   * GET /api/e3/status
   */
  async getPoolStatus(req, res, next) {
    try {
      const queueSize = await taskQueue.size();
      const isFull = await taskQueue.isFull();

      return res.status(200).json({
        success: true,
        data: {
          poolSize: threadPool.poolSize,
          busyWorkers: threadPool.busyWorkersCount,
          idleWorkers: threadPool.idleWorkersCount,
          queueSize,
          queueCapacity: taskQueue.capacity,
          isQueueFull: isFull
        }
      });
    } catch (error) {
      next(error);
    }
  }
};

module.exports = E3TaskController;
