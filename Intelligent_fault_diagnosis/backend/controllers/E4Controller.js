/**
 * Engine E4 Controller: Protocol Fault Analysis Engine HTTP Interface
 * Exposes:
 * - POST /api/e4/analyze (supports both { records: [...] } and { file_id, ...filters, save })
 * - GET  /api/e4/rules   (lists E4's 35 modular fault detection rules)
 */

const { analyzeRecords, analyzeFromE1 } = require('../services/e4/e4Engine');
const { FAULT_RULES } = require('../services/e4/e4RuleEngine');

const E4Controller = {
  /**
   * POST /api/e4/analyze
   */
  async analyze(req, res, next) {
    try {
      const body = req.body || {};
      const {
        records,
        file_id,
        capture_file_id,
        protocol_name,
        protocol,
        source_ip,
        destination_ip,
        start_time,
        end_time,
        save = false,
        limit
      } = body;

      const filters = {
        file_id: file_id || capture_file_id,
        protocol_name: protocol_name || protocol,
        source_ip,
        destination_ip,
        start_time,
        end_time
      };

      // Mode 1: Direct in-memory analysis of provided extracted records
      if (Array.isArray(records)) {
        const result = analyzeRecords(records, { filters });
        return res.status(200).json(result);
      }

      // Mode 2: Fetch records from Engine E1 (MongoDB) by file_id / filters
      if (filters.file_id !== undefined && filters.file_id !== null) {
        const parsedId = Number(filters.file_id);
        if (!Number.isInteger(parsedId) || parsedId <= 0) {
          return res.status(400).json({
            success: false,
            error: {
              code: 'INVALID_FILE_ID',
              message: 'file_id must be a positive integer.'
            }
          });
        }

        const result = await analyzeFromE1(
          { ...filters, file_id: parsedId },
          { saveToE1: Boolean(save), limit }
        );
        return res.status(200).json(result);
      }

      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Provide either a `records` array or a valid `file_id` to analyze.'
        }
      });
    } catch (err) {
      next(err);
    }
  },

  /**
   * GET /api/e4/rules
   */
  async listRules(req, res) {
    const protoFilter = req.query.protocol ? String(req.query.protocol).trim().toUpperCase() : null;
    const filtered = protoFilter
      ? FAULT_RULES.filter((r) => r.protocol === protoFilter)
      : FAULT_RULES;

    const rules = filtered.map((r) => ({
      catalogue_fault_id: r.catalogue_fault_id,
      protocol: r.protocol,
      fault_name: r.fault_name,
      base_severity: r.base_severity,
      window_seconds: r.window_seconds,
      escalation_threshold: r.escalation_threshold || null,
      critical_threshold: r.critical_threshold || null,
      escalated_severity: r.escalated_severity || null,
      correlation_key: r.correlation_key,
      kind: r.kind,
      remediation: r.remediation
    }));

    return res.status(200).json({
      success: true,
      count: rules.length,
      data: rules
    });
  }
};

module.exports = E4Controller;
