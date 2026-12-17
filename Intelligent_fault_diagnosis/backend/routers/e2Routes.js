/**
 * Engine E2 Routes (Protocol Monitoring Engine Interface)
 * Endpoint 4: E3 -> E2 Forward scheduled task
 * Endpoint 9: E5 -> E2 Protocols and status
 */
const express = require('express');
const router = express.Router();
const LogAnalysisPipelineService = require('../services/LogAnalysisPipelineService');

// Forward scheduled task from E3 worker (Endpoint 4)
router.post('/process', async (req, res, next) => {
  try {
    const { taskId, filePath, fileName, taskDetails } = req.body;

    if (!filePath && !fileName) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'MISSING_FILE_PATH',
          message: 'No log file path provided to Engine E2.'
        }
      });
    }

    // Full log parsing, protocol detection & fault diagnosis when invoked for a registered capture file
    if (taskDetails && taskDetails.captureFileId && filePath) {
      // Brief pause so UI reflects the Processing state cleanly while staying well under 30-40s
      await new Promise((resolve) => setTimeout(resolve, 1000));
      const analysis = await LogAnalysisPipelineService.processUploadedFile({
        captureFileId: taskDetails.captureFileId,
        filePath,
        fileName: fileName || taskDetails.fileName
      });

      return res.status(200).json({
        success: true,
        status: 'PROCESSED',
        message: 'Engine E2 processed log file and completed fault diagnosis.',
        data: {
          taskId,
          filePath,
          fileName,
          ...analysis,
          processedAt: new Date().toISOString()
        }
      });
    }

    return res.status(200).json({
      success: true,
      status: 'ACKNOWLEDGED',
      message: 'Engine E2 successfully received and acknowledged scheduled task.',
      data: {
        taskId,
        filePath,
        fileName,
        receivedAt: new Date().toISOString()
      }
    });
  } catch (error) {
    next(error);
  }
});

// Supported protocols query (Endpoint 9)
router.get('/protocols', (req, res) => {
  return res.status(200).json({
    success: true,
    protocols: ['HTTP', 'FTP', 'DNS', 'DNSSEC', 'DHCP', 'SMTP', 'SNMP']
  });
});

module.exports = router;
