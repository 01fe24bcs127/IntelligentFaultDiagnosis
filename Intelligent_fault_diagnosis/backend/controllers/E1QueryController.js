
/**
 * Engine E1: Query Controller
 * Module 3: Query Processing
 * Serves search requests from E5 and retrieval requests from E4.
 * Supports protocol, time range, source IP, destination IP,
 * general keyword search and server-side pagination.
 */

const {
  LogRecord,
  ConnectionDetail,
  Protocol,
  PerformanceMetric,
  FaultRule,
  FaultDiagnosis,
  DiagnosisEvidence,
  CaptureFile
} = require("../models");

const E1QueryController = {

  /**
   * Search and filter log records
   * GET /api/e1/records
   */
  async getRecords(req, res, next) {
    try {
      const {
        protocol,
        protocol_name,
        from,
        to,
        srcIp,
        source_ip,
        dstIp,
        destination_ip,
        file_id,
        capture_file_id,
        search,
        q,
        page = 1,
        limit = 20
      } = req.query;

      const pageNum = Math.max(1, parseInt(page, 10) || 1);
      const limitNum = Math.min(100, Math.max(1, parseInt(limit, 10) || 20));
      const skip = (pageNum - 1) * limitNum;

      const query = {};
      const additionalFilters = [];

      // Filter by capture file
      const targetFileId = file_id || capture_file_id;

      if (targetFileId) {
        const parsedFileId = Number(targetFileId);

        if (!Number.isFinite(parsedFileId)) {
          return res.status(400).json({
            success: false,
            message: "Invalid capture file ID."
          });
        }

        query.file_id = parsedFileId;
      }

      // Filter by protocol parameter
      const targetProtocol = protocol || protocol_name;

      if (targetProtocol) {
        const escapedProtocol = targetProtocol.replace(
          /[.*+?^${}()|[\]\\]/g,
          "\\$&"
        );

        const protoDoc = await Protocol.findOne({
          protocol_name: {
            $regex: `^${escapedProtocol}$`,
            $options: "i"
          }
        }).lean();

        if (!protoDoc) {
          return res.status(200).json({
            success: true,
            total: 0,
            page: pageNum,
            limit: limitNum,
            totalPages: 0,
            data: []
          });
        }

        query.protocol_id = protoDoc.protocol_id;
      }

      // Filter by timestamp range
      if (from || to) {
        query.timestamp = {};

        if (from) {
          const fromDate = new Date(from);

          if (isNaN(fromDate.getTime())) {
            return res.status(400).json({
              success: false,
              message: "Invalid start date."
            });
          }

          query.timestamp.$gte = fromDate;
        }

        if (to) {
          const toDate = new Date(to);

          if (isNaN(toDate.getTime())) {
            return res.status(400).json({
              success: false,
              message: "Invalid end date."
            });
          }

          query.timestamp.$lte = toDate;
        }
      }

      // Filter by source and destination IP
      const ipFilterSrc = srcIp || source_ip;
      const ipFilterDst = dstIp || destination_ip;

      if (ipFilterSrc || ipFilterDst) {
        const connQuery = {};

        if (ipFilterSrc) {
          connQuery.source_ip = ipFilterSrc;
        }

        if (ipFilterDst) {
          connQuery.destination_ip = ipFilterDst;
        }

        const matchingConns = await ConnectionDetail.find(connQuery)
          .select("log_id")
          .lean();

        const matchingLogIds = matchingConns.map((c) => c.log_id);

        if (matchingLogIds.length === 0) {
          return res.status(200).json({
            success: true,
            total: 0,
            page: pageNum,
            limit: limitNum,
            totalPages: 0,
            data: []
          });
        }

        additionalFilters.push({
          log_id: { $in: matchingLogIds }
        });
      }

      // General keyword search
      const searchTerm = (search || q || "").trim();

      if (searchTerm) {
        const escapedSearch = searchTerm.replace(
          /[.*+?^${}()|[\]\\]/g,
          "\\$&"
        );

        // Check whether the search term is an exact protocol name
        const exactProtocol = await Protocol.findOne({
          protocol_name: {
            $regex: `^${escapedSearch}$`,
            $options: "i"
          }
        })
          .select("protocol_id protocol_name")
          .lean();

        if (exactProtocol) {

          // Exact protocol search:
          // Return only records belonging to this protocol.
          additionalFilters.push({
            protocol_id: exactProtocol.protocol_id
          });

        } else {

          // General keyword search for log text and event type
          const searchRegex = new RegExp(escapedSearch, "i");

          const searchConditions = [
            { log_data: searchRegex },
            { event_type: searchRegex }
          ];

          // Search partial protocol names
          const matchingProtocols = await Protocol.find({
            protocol_name: searchRegex
          })
            .select("protocol_id")
            .lean();

          const matchingProtocolIds = matchingProtocols.map(
            (p) => p.protocol_id
          );

          if (matchingProtocolIds.length > 0) {
            searchConditions.push({
              protocol_id: { $in: matchingProtocolIds }
            });
          }

          // Search source and destination IP addresses
          const matchingConnections = await ConnectionDetail.find({
            $or: [
              { source_ip: searchRegex },
              { destination_ip: searchRegex }
            ]
          })
            .select("log_id")
            .lean();

          const matchingLogIds = matchingConnections.map(
            (c) => c.log_id
          );

          if (matchingLogIds.length > 0) {
            searchConditions.push({
              log_id: { $in: matchingLogIds }
            });
          }

          // Search numeric log ID
          if (/^\d+$/.test(searchTerm)) {
            searchConditions.push({
              log_id: Number(searchTerm)
            });
          }

          additionalFilters.push({
            $or: searchConditions
          });
        }
      }

      // Combine all filters
      if (additionalFilters.length > 0) {
        query.$and = additionalFilters;
      }

      // Count matching records
      const total = await LogRecord.countDocuments(query);

      // Retrieve records
      const records = await LogRecord.find(query)
        .sort({ timestamp: -1 })
        .skip(skip)
        .limit(limitNum)
        .lean();

      // Populate protocol names
      const protoDocs = await Protocol.find().lean();

      const protoMap = {};

      protoDocs.forEach((p) => {
        protoMap[p.protocol_id] = p.protocol_name;
      });

      // Populate connection details
      const logIds = records.map((r) => r.log_id);

      const connections = await ConnectionDetail.find({
        log_id: { $in: logIds }
      }).lean();

      const connMap = {};

      connections.forEach((c) => {
        connMap[c.log_id] = c;
      });

      // Combine results
      const populated = records.map((r) => ({
        ...r,
        protocol_name: protoMap[r.protocol_id] || "UNKNOWN",
        connection_detail: connMap[r.log_id] || null
      }));

      return res.status(200).json({
        success: true,
        total,
        page: pageNum,
        limit: limitNum,
        totalPages: Math.ceil(total / limitNum),
        data: populated
      });

    } catch (error) {
      next(error);
    }
  },

  /**
   * Retrieve performance metrics
   * GET /api/e1/metrics
   */
  async getMetrics(req, res, next) {
    try {
      const {
        file_id,
        capture_file_id,
        metric_name,
        limit = 100
      } = req.query;

      const query = {};

      const targetFileId = file_id || capture_file_id;

      if (targetFileId) {
        query.file_id = Number(targetFileId);
      }

      if (metric_name) {
        query.metric_name = metric_name;
      }

      const metrics = await PerformanceMetric.find(query)
        .sort({ calculated_time: -1 })
        .limit(parseInt(limit, 10) || 100)
        .lean();

      return res.status(200).json({
        success: true,
        count: metrics.length,
        data: metrics
      });

    } catch (error) {
      next(error);
    }
  },

  /**
   * Retrieve active fault detection rules for Engine E4
   * GET /api/e1/rules
   */
  async getRules(req, res, next) {
    try {
      const { protocol, priority } = req.query;
      const query = {};

      if (priority) {
        query.priority = priority.toUpperCase();
      }

      if (protocol) {
        const escapedProtocol = protocol.replace(
          /[.*+?^${}()|[\]\\]/g,
          "\\$&"
        );

        const protoDoc = await Protocol.findOne({
          protocol_name: {
            $regex: `^${escapedProtocol}$`,
            $options: "i"
          }
        }).lean();

        if (protoDoc) {
          query.protocol_id = protoDoc.protocol_id;
        } else {
          return res.status(200).json({
            success: true,
            count: 0,
            data: []
          });
        }
      }

      const rules = await FaultRule.find(query).lean();

      const protoDocs = await Protocol.find().lean();

      const protoMap = {};

      protoDocs.forEach((p) => {
        protoMap[p.protocol_id] = p.protocol_name;
      });

      const populated = rules.map((r) => ({
        ...r,
        protocol: protoMap[r.protocol_id] || "ALL"
      }));

      return res.status(200).json({
        success: true,
        count: populated.length,
        data: populated
      });

    } catch (error) {
      next(error);
    }
  },

  /**
   * Retrieve fault diagnoses and evidence
   * GET /api/e1/diagnoses
   */
  async getDiagnoses(req, res, next) {
    try {
      const {
        severity,
        status,
        page = 1,
        limit = 20
      } = req.query;

      const pageNum = Math.max(1, parseInt(page, 10) || 1);
      const limitNum = Math.min(100, Math.max(1, parseInt(limit, 10) || 20));
      const skip = (pageNum - 1) * limitNum;

      const query = {};

      if (severity) {
        query.severity = severity.toUpperCase();
      }

      if (status) {
        query.status = status.toUpperCase();
      }

      const total = await FaultDiagnosis.countDocuments(query);

      const diagnoses = await FaultDiagnosis.find(query)
        .sort({ diagnosis_time: -1 })
        .skip(skip)
        .limit(limitNum)
        .lean();

      // Populate diagnosis evidence
      const diagIds = diagnoses.map((d) => d.diagnosis_id);

      const evidences = await DiagnosisEvidence.find({
        diagnosis_id: { $in: diagIds }
      }).lean();

      const evidenceMap = {};

      evidences.forEach((ev) => {
        if (!evidenceMap[ev.diagnosis_id]) {
          evidenceMap[ev.diagnosis_id] = [];
        }

        evidenceMap[ev.diagnosis_id].push(ev);
      });

      const populated = diagnoses.map((d) => ({
        ...d,
        evidence_list: evidenceMap[d.diagnosis_id] || []
      }));

      return res.status(200).json({
        success: true,
        total,
        page: pageNum,
        limit: limitNum,
        totalPages: Math.ceil(total / limitNum),
        data: populated
      });

    } catch (error) {
      next(error);
    }
  },

  /**
   * Retrieve capture files list and lifecycle status
   * GET /api/e1/files
   */
  async getFiles(req, res, next) {
    try {
      const files = await CaptureFile.find()
        .sort({ upload_time: -1 })
        .lean();

      return res.status(200).json({
        success: true,
        count: files.length,
        data: files
      });

    } catch (error) {
      next(error);
    }
  }
};

module.exports = E1QueryController;
