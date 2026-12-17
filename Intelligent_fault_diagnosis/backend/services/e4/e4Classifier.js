/**
 * Engine E4 - Module 5: If-Else Based Fault Classifier (Algorithm F)
 *
 * Purpose:
 * - Applies deterministic if / else if / else classification rules to correlated groups.
 * - Filters out healthy tracked flows that did not cross burst thresholds.
 * - Escalates severity when sliding-window thresholds are exceeded.
 * - Generates diagnostic explanations, remediation advice, and supporting log evidence.
 */

const SEVERITY_PRIORITY = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0
};

function pickHigherSeverity(sevA, sevB) {
  const rankA = SEVERITY_PRIORITY[String(sevA || 'LOW').toUpperCase()] || 0;
  const rankB = SEVERITY_PRIORITY[String(sevB || 'LOW').toUpperCase()] || 0;
  return rankA >= rankB ? String(sevA).toUpperCase() : String(sevB).toUpperCase();
}

/**
 * Algorithm F: Classifies a single correlated group using explicit if-else logic.
 * Returns a structured diagnosis object, or null if a tracked flow remained within normal limits.
 */
function classifyCorrelatedGroup(group) {
  if (!group || !Array.isArray(group.sortedHits) || group.sortedHits.length === 0) {
    return null;
  }

  const hits = group.sortedHits;
  const stats = group.windowStats || { totalHits: hits.length, peakInWindow: hits.length, peakDistinctCount: 0, windowSeconds: 60 };
  const sampleHit = hits[0];

  // Determine whether any hit is directly abnormal (vs tracked normal flow)
  let hasAbnormalHit = false;
  let highestBaseSeverity = 'LOW';
  for (let i = 0; i < hits.length; i++) {
    if (hits[i].kind === 'ABNORMAL') {
      hasAbnormalHit = true;
    }
    highestBaseSeverity = pickHigherSeverity(highestBaseSeverity, hits[i].base_severity);
  }

  const ruleId = group.catalogue_fault_id;
  const peak = stats.peakInWindow;
  const distinctCount = stats.peakDistinctCount;
  const escThreshold = sampleHit.escalation_threshold;
  const critThreshold = sampleHit.critical_threshold;

  // Step 1: If-Else check for tracked flow rules that only trigger when threshold is breached
  if (!hasAbnormalHit) {
    if (ruleId === 'DHCP-04') {
      // Rogue DHCP requires > 1 distinct server_addr within 300s
      if (distinctCount < 2) {
        return null;
      }
    } else if (escThreshold) {
      if (peak < escThreshold) {
        return null; // Within normal threshold; not a fault
      }
    } else {
      return null;
    }
  }

  // Step 2: If-Else severity assignment and escalation
  let finalSeverity = highestBaseSeverity;

  if (critThreshold && peak >= critThreshold) {
    finalSeverity = 'CRITICAL';
  } else if (escThreshold && peak >= escThreshold && sampleHit.escalated_severity) {
    finalSeverity = pickHigherSeverity(finalSeverity, sampleHit.escalated_severity);
  } else if (finalSeverity === 'CRITICAL' || finalSeverity === 'HIGH' || finalSeverity === 'MEDIUM' || finalSeverity === 'LOW') {
    // Keep highest observed severity from the matched records
    finalSeverity = highestBaseSeverity;
  } else {
    finalSeverity = 'MEDIUM';
  }

  // Step 3: Collect unique supporting evidence log_ids and reasons
  const evidenceLogIds = [];
  const seenLogIds = new Set();
  const sampleReasons = [];
  const seenReasons = new Set();

  for (let i = 0; i < hits.length; i++) {
    const h = hits[i];
    const logId = h.record ? h.record.log_id : null;
    if (logId !== null && logId !== undefined && Number.isInteger(Number(logId)) && Number(logId) > 0) {
      if (!seenLogIds.has(Number(logId))) {
        seenLogIds.add(Number(logId));
        evidenceLogIds.push(Number(logId));
      }
    }
    if (h.reason && !seenReasons.has(h.reason) && sampleReasons.length < 3) {
      seenReasons.add(h.reason);
      sampleReasons.push(h.reason);
    }
  }

  // Step 4: Build diagnostic explanation
  const firstRecord = sampleHit.record || {};
  const lastRecord = hits[hits.length - 1].record || {};
  const sourceIp = firstRecord.source_ip || '';
  const destinationIp = firstRecord.destination_ip || '';
  const diagTime = lastRecord.timestamp instanceof Date
    ? lastRecord.timestamp.toISOString()
    : new Date().toISOString();

  const endpointSummary = sourceIp && destinationIp
    ? ` between ${sourceIp} and ${destinationIp}`
    : sourceIp
      ? ` from ${sourceIp}`
      : destinationIp
        ? ` targeting ${destinationIp}`
        : '';

  const windowDetail = ruleId === 'DHCP-04'
    ? `${distinctCount} distinct DHCP servers observed within ${stats.windowSeconds}s`
    : `${stats.totalHits} occurrence(s), peak ${peak} within ${stats.windowSeconds}s`;

  const reasonText = sampleReasons.length > 0 ? sampleReasons.join('; ') : group.fault_name;
  const description = `[${group.protocol}] ${reasonText}${endpointSummary} (${windowDetail}).`;

  const evidenceDescription = evidenceLogIds.length > 0
    ? `Supporting log_id(s): ${evidenceLogIds.slice(0, 10).join(', ')}${evidenceLogIds.length > 10 ? ` (+${evidenceLogIds.length - 10} more)` : ''}`
    : `Detected from ${stats.totalHits} in-memory record(s) under ${group.correlationKey}`;

  return {
    catalogue_fault_id: ruleId,
    protocol_name: group.protocol,
    fault_name: group.fault_name,
    severity: finalSeverity,
    occurrence_count: stats.totalHits,
    peak_in_window: peak,
    window_seconds: stats.windowSeconds,
    source_ip: sourceIp,
    destination_ip: destinationIp,
    description,
    remediation: sampleHit.remediation || '',
    diagnosis_time: diagTime,
    status: 'ACTIVE',
    evidence_log_ids: evidenceLogIds,
    evidence_description: evidenceDescription
  };
}

/**
 * Classifies all correlated groups and orders final faults by severity (highest first).
 */
function classifyAllGroups(correlatedGroups) {
  if (!Array.isArray(correlatedGroups) || correlatedGroups.length === 0) {
    return [];
  }

  const diagnoses = [];
  for (let i = 0; i < correlatedGroups.length; i++) {
    const diag = classifyCorrelatedGroup(correlatedGroups[i]);
    if (diag) {
      diagnoses.push(diag);
    }
  }

  // Order highest severity first (CRITICAL > HIGH > MEDIUM > LOW)
  diagnoses.sort((a, b) => {
    const diff = (SEVERITY_PRIORITY[b.severity] || 0) - (SEVERITY_PRIORITY[a.severity] || 0);
    if (diff !== 0) return diff;
    return b.peak_in_window - a.peak_in_window;
  });

  return diagnoses;
}

module.exports = {
  SEVERITY_PRIORITY,
  pickHigherSeverity,
  classifyCorrelatedGroup,
  classifyAllGroups
};

// Standalone quick check: node services/e4/e4Classifier.js
if (require.main === module) {
  const { normalizeBatch } = require('./e4DataAdapter');
  const { evaluateAllRecords } = require('./e4RuleEngine');
  const { correlateRuleHits } = require('./e4Correlator');

  // 5 NXDOMAIN hits within 60s -> escalates DNS-01 from MEDIUM to HIGH
  // 2 normal FTP port-21 hits -> below threshold (10), should NOT produce a fault
  const rawSample = [
    { log_id: 11, protocol_name: 'DNS', timestamp: '2026-12-15T10:00:00Z', connection_detail: { source_ip: '10.0.0.8', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'a1.bad', response_code: 'NXDOMAIN' } },
    { log_id: 12, protocol_name: 'DNS', timestamp: '2026-12-15T10:00:10Z', connection_detail: { source_ip: '10.0.0.8', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'a2.bad', response_code: 'NXDOMAIN' } },
    { log_id: 13, protocol_name: 'DNS', timestamp: '2026-12-15T10:00:20Z', connection_detail: { source_ip: '10.0.0.8', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'a3.bad', response_code: 'NXDOMAIN' } },
    { log_id: 14, protocol_name: 'DNS', timestamp: '2026-12-15T10:00:30Z', connection_detail: { source_ip: '10.0.0.8', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'a4.bad', response_code: 'NXDOMAIN' } },
    { log_id: 15, protocol_name: 'DNS', timestamp: '2026-12-15T10:00:40Z', connection_detail: { source_ip: '10.0.0.8', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'a5.bad', response_code: 'NXDOMAIN' } },
    { log_id: 16, protocol_name: 'FTP', timestamp: '2026-12-15T10:00:01Z', connection_detail: { source_ip: '10.0.0.9', destination_ip: '10.0.0.50', destination_port: 21 }, protocol_detail: { command: 'USER' } },
    { log_id: 17, protocol_name: 'FTP', timestamp: '2026-12-15T10:00:05Z', connection_detail: { source_ip: '10.0.0.9', destination_ip: '10.0.0.50', destination_port: 21 }, protocol_detail: { command: 'PASS' } }
  ];

  const { validRecords } = normalizeBatch(rawSample);
  const hits = evaluateAllRecords(validRecords);
  const correlated = correlateRuleHits(hits);
  const diagnoses = classifyAllGroups(correlated);

  console.log('--- E4 Module 5 (e4Classifier) Self-Check ---');
  console.log('Correlated groups:', correlated.length);
  console.log('Final classified faults:', JSON.stringify(diagnoses, null, 2));
}
