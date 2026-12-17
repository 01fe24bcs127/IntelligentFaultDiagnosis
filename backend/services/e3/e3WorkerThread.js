/**
 * Engine E3: Worker Thread Script (Module 4)
 * Runs in a separate OS thread via Node.js 'worker_threads'.
 * Strictly performs forwarding and execution management:
 * - Forwards log file path and task details to Engine E2 (POST /api/e2/process).
 * - Receives acknowledgement and processing status.
 * - Reports completion or failure back to the thread pool scheduler.
 * - Does NOT perform log parsing or metric calculation.
 */
const { parentPort, workerData } = require('worker_threads');
const http = require('http');

const workerId = workerData ? workerData.workerId : 0;
const defaultE2Port = process.env.PORT || 5000;

function sendToE2(filePath, taskDetails, options = {}) {
  return new Promise((resolve, reject) => {
    // If mock mode flag is explicitly enabled for unit tests
    if (options.useE2Mock) {
      if (options.mockFail) {
        return setTimeout(() => reject(new Error('Simulated E2 service failure')), 50);
      }
      return setTimeout(() => {
        resolve({
          success: true,
          status: 'PROCESSED_BY_E2_MOCK',
          message: 'E2 mock acknowledged file processing',
          filePath
        });
      }, options.mockDelay || 50);
    }

    const payload = JSON.stringify({
      taskId: taskDetails.taskId,
      filePath,
      fileName: taskDetails.fileName,
      fileId: taskDetails.captureFileId || taskDetails.fileId,
      taskDetails
    });

    const port = options.e2Port || defaultE2Port;
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: '/api/e2/process',
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload)
        },
        timeout: options.timeout || 15000
      },
      (res) => {
        let responseData = '';
        res.on('data', (chunk) => (responseData += chunk));
        res.on('end', () => {
          try {
            const parsed = JSON.parse(responseData);
            if (res.statusCode >= 200 && res.statusCode < 300 && parsed.success !== false) {
              resolve(parsed);
            } else {
              const errMsg = (parsed.error && parsed.error.message) || `E2 rejected request with status ${res.statusCode}`;
              reject(new Error(errMsg));
            }
          } catch (e) {
            if (res.statusCode >= 200 && res.statusCode < 300) {
              resolve({ success: true, raw: responseData });
            } else {
              reject(new Error(`E2 returned HTTP ${res.statusCode}: ${responseData}`));
            }
          }
        });
      }
    );

    req.on('timeout', () => {
      req.destroy();
      reject(new Error('E2 communication timed out'));
    });

    req.on('error', (err) => {
      reject(new Error(`Failed to forward task to Engine E2: ${err.message}`));
    });

    req.write(payload);
    req.end();
  });
}

if (parentPort) {
  parentPort.on('message', async (message) => {
    if (!message || message.type !== 'RUN_TASK') return;

    const { task, options } = message;

    try {
      const result = await sendToE2(task.filePath, task, options);
      parentPort.postMessage({
        type: 'TASK_SUCCESS',
        taskId: task.taskId,
        workerId,
        result
      });
    } catch (error) {
      parentPort.postMessage({
        type: 'TASK_ERROR',
        taskId: task.taskId,
        workerId,
        error: {
          message: error.message,
          code: error.code || 'E2_COMMUNICATION_ERROR'
        }
      });
    }
  });
}

module.exports = { sendToE2 };
