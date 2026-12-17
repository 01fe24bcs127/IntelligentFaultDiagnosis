const { CaptureFile, LogRecord, FaultDiagnosis, FaultRule, Protocol } = require('../models');

class DashboardRepository {
  /**
   * Operation 14: Retrieve dashboard-related database information.
   */
  async getDashboardSummary() {
    const total_capture_files = await CaptureFile.countDocuments();
    const total_log_records = await LogRecord.countDocuments();

    // Group files by status
    const fileStatusAgg = await CaptureFile.aggregate([
      { $group: { _id: '$processing_status', count: { $sum: 1 } } }
    ]);
    const capture_files_by_status = {};
    for (const item of fileStatusAgg) {
      if (item._id) capture_files_by_status[item._id] = item.count;
    }

    // Protocol distribution
    const protoAgg = await LogRecord.aggregate([
      { $group: { _id: '$protocol_id', count: { $sum: 1 } } }
    ]);
    const protocol_distribution = {};
    for (const p of protoAgg) {
      const proto = await Protocol.findOne({ protocol_id: p._id }).lean();
      const name = proto ? proto.protocol_name : `Proto_${p._id}`;
      protocol_distribution[name] = p.count;
    }

    // Fault diagnoses by severity
    const sevAgg = await FaultDiagnosis.aggregate([
      { $group: { _id: '$severity', count: { $sum: 1 } } }
    ]);
    const faults_by_severity = {};
    for (const s of sevAgg) {
      if (s._id) faults_by_severity[s._id] = s.count;
    }

    // Active faults
    const active_faults_count = await FaultDiagnosis.countDocuments({
      status: { $in: ['ACTIVE', 'DETECTED'] }
    });

    // Recent 5 alerts
    const recentAlertsRaw = await FaultDiagnosis.find()
      .sort({ diagnosis_time: -1 })
      .limit(5)
      .lean();

    const recent_alerts = [];
    for (const d of recentAlertsRaw) {
      const rule = await FaultRule.findOne({ rule_id: d.rule_id }).lean();
      recent_alerts.push({
        diagnosis_id: d.diagnosis_id,
        category: d.fault_name || d.fault_category,
        severity: d.severity,
        reason: d.description || d.diagnosis_reason,
        status: d.status,
        time: d.diagnosis_time ? d.diagnosis_time.toISOString() : null,
        rule: rule ? (rule.rule_name || rule.alert_name) : null
      });
    }

    return {
      total_capture_files,
      total_log_records,
      capture_files_by_status,
      protocol_distribution,
      faults_by_severity,
      active_faults_count,
      recent_alerts
    };
  }

  async getDashboardOverview(fileLimit = 50) {
    const [filesRaw, protocols, rules] = await Promise.all([
      CaptureFile.find({ upload_source: 'DASHBOARD' })
        .sort({ upload_time: -1, file_id: -1 })
        .limit(fileLimit)
        .lean(),
      Protocol.find().lean(),
      FaultRule.find().lean()
    ]);

    const dashboardFileIds = filesRaw.map((f) => f.file_id);
    const recentDiagnosesRaw = dashboardFileIds.length > 0
      ? await FaultDiagnosis.find({ file_id: { $in: dashboardFileIds } })
          .sort({ diagnosis_time: -1, diagnosis_id: -1 })
          .limit(20)
          .lean()
      : [];

    const protoById = {};
    for (const p of protocols) {
      protoById[p.protocol_id] = p.protocol_name;
    }

    const ruleById = {};
    for (const r of rules) {
      ruleById[r.rule_id] = r;
    }

    // Backfill protocol/fault metadata for older seeded files if missing
    const fileIdsNeedingEnrich = filesRaw
      .filter((f) => !f.detected_protocol || f.detected_protocol === 'Unknown')
      .map((f) => f.file_id);

    const logProtoByFile = {};
    const diagByFile = {};

    if (fileIdsNeedingEnrich.length > 0) {
      const [logProtoAgg, fileDiags] = await Promise.all([
        LogRecord.aggregate([
          { $match: { file_id: { $in: fileIdsNeedingEnrich } } },
          { $group: { _id: { file_id: '$file_id', protocol_id: '$protocol_id' }, count: { $sum: 1 } } },
          { $sort: { count: -1 } }
        ]),
        FaultDiagnosis.find({ file_id: { $in: fileIdsNeedingEnrich } })
          .sort({ diagnosis_time: -1 })
          .lean()
      ]);

      for (const item of logProtoAgg) {
        const fid = item._id.file_id;
        if (!logProtoByFile[fid]) {
          logProtoByFile[fid] = protoById[item._id.protocol_id] || 'Unknown';
        }
      }

      for (const d of fileDiags) {
        if (d.file_id && !diagByFile[d.file_id]) {
          diagByFile[d.file_id] = d;
        }
      }
    }

    const statusLabelMap = {
      UPLOADED: 'Uploaded',
      QUEUED: 'Uploaded',
      PROCESSING: 'Processing',
      PROCESSED: 'Processed',
      FAILED: 'Failed'
    };

    const uploadedFiles = filesRaw.map((f) => {
      const rawStatus = String(f.processing_status || 'PROCESSED').toUpperCase();
      const uiStatus = statusLabelMap[rawStatus] || f.processing_status || 'Processed';
      const fallbackDiag = diagByFile[f.file_id];
      const protocol =
        f.detected_protocol && f.detected_protocol !== 'Unknown'
          ? f.detected_protocol
          : logProtoByFile[f.file_id] || 'Unknown';
      const fault =
        f.detected_fault && f.detected_fault !== 'Pending Analysis'
          ? f.detected_fault
          : rawStatus === 'PROCESSED'
            ? fallbackDiag
              ? fallbackDiag.fault_name
              : 'No Fault Detected'
            : rawStatus === 'PROCESSING'
              ? 'Analyzing...'
              : rawStatus === 'FAILED'
                ? 'Analysis Failed'
                : 'Pending Analysis';

      return {
        file_id: f.file_id,
        upload_time: f.upload_time,
        protocol,
        fault,
        severity: f.fault_severity || (fallbackDiag ? fallbackDiag.severity : 'NONE'),
        status: uiStatus,
        raw_status: rawStatus,
        source: f.file_name,
        diagnostic_reason: f.diagnostic_reason || ''
      };
    });

    const enrichedFaults = recentDiagnosesRaw.map((d) => {
      const rule = ruleById[d.rule_id];
      const protoName =
        d.protocol_name ||
        (rule && protoById[rule.protocol_id]) ||
        'Network';
      return {
        diagnosis_id: d.diagnosis_id,
        file_id: d.file_id || null,
        fault_name: d.fault_name || d.fault_category || 'Network Fault',
        severity: String(d.severity || 'MEDIUM').toUpperCase(),
        protocol_name: protoName,
        description: d.description || d.diagnosis_reason || (rule ? rule.description : ''),
        remediation: d.remediation || '',
        diagnosis_time: d.diagnosis_time,
        status: d.status || 'ACTIVE'
      };
    });

    const activeFaults = dashboardFileIds.length > 0
      ? await FaultDiagnosis.find({
          file_id: { $in: dashboardFileIds },
          status: { $in: ['ACTIVE', 'DETECTED'] }
        })
          .sort({ diagnosis_time: -1, diagnosis_id: -1 })
          .lean()
      : [];

    let criticalCount = 0;
    let highCount = 0;
    let mediumCount = 0;
    let lowCount = 0;
    let latestCritical = null;
    let latestHigh = null;
    let latestMedium = null;
    let latestLow = null;

    for (const d of activeFaults) {
      const sev = String(d.severity || '').toUpperCase();
      if (sev === 'CRITICAL') {
        criticalCount++;
        if (!latestCritical) latestCritical = d;
      } else if (sev === 'HIGH') {
        highCount++;
        if (!latestHigh) latestHigh = d;
      } else if (sev === 'MEDIUM') {
        mediumCount++;
        if (!latestMedium) latestMedium = d;
      } else if (sev === 'LOW') {
        lowCount++;
        if (!latestLow) latestLow = d;
      }
    }

    const highestSeverity =
      criticalCount > 0
        ? 'Critical'
        : highCount > 0
          ? 'High'
          : mediumCount > 0
            ? 'Medium'
            : lowCount > 0
              ? 'Low'
              : 'Normal';

    return {
      uploadedFiles,
      recentFaults: enrichedFaults.slice(0, 3),
      allFaults: enrichedFaults,
      severitySummary: {
        highestSeverity,
        totalActive: activeFaults.length,
        counts: {
          critical: criticalCount,
          high: highCount,
          medium: mediumCount,
          low: lowCount
        },
        descriptions: {
          critical: latestCritical
            ? `${latestCritical.fault_name} requires immediate remediation.`
            : 'No critical faults active.',
          high: latestHigh
            ? `${latestHigh.fault_name} requires urgent attention.`
            : 'No high-severity faults active.',
          medium: latestMedium
            ? `${latestMedium.fault_name} causing intermittent degradation.`
            : 'No medium-severity faults active.',
          low: latestLow
            ? `${latestLow.fault_name} observed within monitored threshold.`
            : 'No low-severity faults active.'
        }
      }
    };
  }
}

module.exports = new DashboardRepository();
