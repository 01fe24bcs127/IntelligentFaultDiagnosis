/**
 * Engine E1: Ingestion Controller
 * Module 1: Data Ingestion
 * Receives attributes, connection details, and metrics from E2.
 * Receives classification, severity, reason, and evidence from E4.
 * Validates before storing and returns insertion status and storage acknowledgement.
 */

const {
  CaptureFile,
  FaultDiagnosis,
  DiagnosisEvidence,
  LogRecord,
  getNextSequence
} = require('../models');

const { LogIngestionService } = require('../services');
const VALID_PROTOCOLS = ['HTTP', 'FTP', 'DNS', 'DNSSEC', 'DHCP', 'SMTP', 'SNMP'];
const VALID_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const net = require('net');

const E1IngestController = {

  /**
   * Ingest protocol monitoring data from Engine E2
   * POST /api/e1/ingest/protocol-data
   */
  async ingestProtocolData(req, res, next) {
    try {
      const payload = req.body || {};
      const fileId = payload.file_id || payload.capture_file_id;

      if (!fileId || !Number.isInteger(Number(fileId)) || Number(fileId) <= 0) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'MISSING_FILE_ID',
            message: 'A valid file_id (or capture_file_id) is required.'
          }
        });
      }

      const file = await CaptureFile.findOne({
        file_id: Number(fileId)
      });

      if (!file) {
        return res.status(404).json({
          success: false,
          error: {
            code: 'FILE_NOT_FOUND',
            message: `Capture file with ID ${fileId} was not found.`
          }
        });
      }

      const entries = Array.isArray(payload.records)
        ? payload.records
        : [payload];

      if (
        entries.length === 0 ||
        (entries.length === 1 &&
          !entries[0].protocol_name &&
          !entries[0].protocol)
      ) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'EMPTY_PAYLOAD',
            message: 'No valid protocol records provided.'
          }
        });
      }

      let ingestedCount = 0;
      const errors = [];
      const results = [];

      for (let i = 0; i < entries.length; i++) {
        const item = entries[i] || {};
        const protoName = String(
          item.protocol_name || item.protocol || ''
        ).trim().toUpperCase();

        if (!VALID_PROTOCOLS.includes(protoName)) {
          errors.push({
            index: i,
            error: `Unsupported protocol: '${protoName}'`
          });
          continue;
        }

        const connection = item.connection_data;

        if (
          !connection ||
          !net.isIP(String(connection.source_ip || '')) ||
          !net.isIP(String(connection.destination_ip || '')) ||
          !Number.isInteger(Number(connection.source_port)) ||
          Number(connection.source_port) < 0 ||
          Number(connection.source_port) > 65535 ||
          !Number.isInteger(Number(connection.destination_port)) ||
          Number(connection.destination_port) < 0 ||
          Number(connection.destination_port) > 65535
        ) {
          errors.push({
            index: i,
            error: 'Valid source/destination IP addresses and ports are required.'
          });
          continue;
        }

        if (
          item.timestamp !== undefined &&
          Number.isNaN(new Date(item.timestamp).getTime())
        ) {
          errors.push({
            index: i,
            error: 'Invalid timestamp.'
          });
          continue;
        }

        if (
          item.protocol_details !== undefined &&
          (typeof item.protocol_details !== 'object' ||
            item.protocol_details === null ||
            Array.isArray(item.protocol_details))
        ) {
          errors.push({
            index: i,
            error: 'protocol_details must be an object.'
          });
          continue;
        }

        if (
          item.metrics !== undefined &&
          !Array.isArray(item.metrics)
        ) {
          errors.push({
            index: i,
            error: 'metrics must be an array.'
          });
          continue;
        }

        try {
          const result = await LogIngestionService.ingestCompleteLogEntry({
            file_id: file.file_id,
            protocol_name: protoName,
            timestamp: item.timestamp
              ? new Date(item.timestamp)
              : new Date(),
            event_type: item.event_type || `${protoName}_EVENT`,
            log_data: item.log_data || `${protoName} transaction`,
            connection_data: connection,
            protocol_details: item.protocol_details || {},
            metrics: item.metrics || []
          });

          ingestedCount++;

          results.push({
            index: i,
            success: true,
            log_id: result.log_id
          });
        } catch (itemErr) {
          errors.push({
            index: i,
            error: itemErr.message
          });

          results.push({
            index: i,
            success: false,
            error: itemErr.message
          });
        }
      }

      if (ingestedCount > 0) {
        await CaptureFile.updateOne(
          { file_id: file.file_id },
          { $set: { processing_status: 'MONITORED' } }
        );
      }

      return res.status(200).json({
        success: errors.length === 0,
        message: 'Protocol ingestion processing completed.',
        data: {
          file_id: file.file_id,
          ingested_count: ingestedCount,
          error_count: errors.length,
          results,
          errors: errors.length > 0 ? errors : undefined,
          status: ingestedCount > 0 ? 'MONITORED' : 'FAILED'
        }
      });
    } catch (error) {
      next(error);
    }
  },

  /**
   * Ingest fault diagnosis results from Engine E4
   * POST /api/e1/ingest/diagnosis
   */
  async ingestDiagnosis(req, res, next) {
    try {
      const payload = req.body || {};
      const fileId = payload.file_id || payload.capture_file_id;

      const items = Array.isArray(payload.diagnoses)
        ? payload.diagnoses
        : [payload];

      if (
        items.length === 0 ||
        (items.length === 1 && !items[0].fault_name)
      ) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'EMPTY_PAYLOAD',
            message: 'No fault diagnosis records provided.'
          }
        });
      }

      if (
        fileId &&
        (!Number.isInteger(Number(fileId)) ||
          Number(fileId) <= 0)
      ) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'INVALID_FILE_ID',
            message: 'A valid file ID is required.'
          }
        });
      }

      if (
        fileId &&
        !(await CaptureFile.findOne({
          file_id: Number(fileId)
        }))
      ) {
        return res.status(404).json({
          success: false,
          error: {
            code: 'FILE_NOT_FOUND',
            message: `Capture file ${fileId} was not found.`
          }
        });
      }

      const createdDiagnoses = [];
      const errors = [];

      for (let i = 0; i < items.length; i++) {
        const item = items[i] || {};

        if (
          !item.fault_name ||
          typeof item.fault_name !== 'string'
        ) {
          errors.push({
            index: i,
            error: 'fault_name is required.'
          });
          continue;
        }

        const severity = String(
          item.severity || 'MEDIUM'
        ).toUpperCase();

        if (!VALID_SEVERITIES.includes(severity)) {
          errors.push({
            index: i,
            error: `Invalid severity. Allowed values: ${VALID_SEVERITIES.join(', ')}`
          });
          continue;
        }

        if (
          item.diagnosis_time &&
          Number.isNaN(new Date(item.diagnosis_time).getTime())
        ) {
          errors.push({
            index: i,
            error: 'Invalid diagnosis_time.'
          });
          continue;
        }

        const evidenceLogIds = Array.isArray(item.evidence_log_ids)
          ? item.evidence_log_ids.map(Number)
          : item.log_id !== undefined
            ? [Number(item.log_id)]
            : [];

        if (
          evidenceLogIds.some(
            id => !Number.isInteger(id) || id <= 0
          )
        ) {
          errors.push({
            index: i,
            error: 'Evidence log IDs must be positive integers.'
          });
          continue;
        }

        if (evidenceLogIds.length) {
          const existingLogs = await LogRecord.find({
            log_id: { $in: evidenceLogIds }
          }).select('log_id').lean();

          const existingIds = new Set(
            existingLogs.map(log => log.log_id)
          );

          const missingIds = evidenceLogIds.filter(
            id => !existingIds.has(id)
          );

          if (missingIds.length) {
            errors.push({
              index: i,
              error: `Evidence references missing log IDs: ${missingIds.join(', ')}`
            });
            continue;
          }
        }

        try {
          const diagnosisId = await getNextSequence('diagnosis_id');

          const diagDoc = await FaultDiagnosis.create({
            diagnosis_id: diagnosisId,
            rule_id: item.rule_id || 1,
            fault_name: item.fault_name,
            description: item.description || item.diagnosis_reason || '',
            severity,
            diagnosis_time: item.diagnosis_time
              ? new Date(item.diagnosis_time)
              : new Date(),
            status: item.status || 'ACTIVE'
          });

          for (const logId of evidenceLogIds) {
            const evidenceId = await getNextSequence('evidence_id');

            await DiagnosisEvidence.create({
              evidence_id: evidenceId,
              diagnosis_id: diagnosisId,
              log_id: logId,
              evidence_description:
                item.evidence_description ||
                `Log record #${logId} flagged under ${item.fault_name}`
            });
          }

          createdDiagnoses.push({
            diagnosis_id: diagnosisId,
            fault_name: diagDoc.fault_name,
            severity: diagDoc.severity,
            evidence_count: evidenceLogIds.length
          });
        } catch (itemErr) {
          errors.push({
            index: i,
            error: itemErr.message
          });
        }
      }

      if (fileId && createdDiagnoses.length > 0) {
        await CaptureFile.updateOne(
          { file_id: Number(fileId) },
          { $set: { processing_status: 'DIAGNOSED' } }
        );
      }

      return res.status(200).json({
        success: errors.length === 0,
        message: 'Diagnosis ingestion processing completed.',
        data: {
          file_id: fileId ? Number(fileId) : undefined,
          diagnoses_count: createdDiagnoses.length,
          diagnoses: createdDiagnoses,
          errors: errors.length > 0 ? errors : undefined,
          status: createdDiagnoses.length > 0
            ? 'DIAGNOSED'
            : 'FAILED'
        }
      });
    } catch (error) {
      next(error);
    }
  }
};

module.exports = E1IngestController;