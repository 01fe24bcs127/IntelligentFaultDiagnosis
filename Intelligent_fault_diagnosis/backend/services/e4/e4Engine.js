/**
 * Engine E4 - Module 6: Protocol Fault Analysis Engine Orchestrator & CLI
 *
 * Purpose:
 * - Connects all E4 DSA modules in sequence:
 *   Data Adapter -> Linear Search -> Rule Engine -> Correlator (HashMap + Merge Sort + Sliding Window/Deque) -> Classifier.
 * - Provides both in-memory analysis (`analyzeRecords`) and E1 database-backed analysis (`analyzeFromE1`).
 * - Can run standalone from CLI (`node services/e4/e4Engine.js` or `--fileId <id>`).
 */

const { normalizeBatch, fetchRecordsFromE1 } = require('./e4DataAdapter');
const { linearSearchRecords } = require('./e4LinearSearch');
const { evaluateAllRecords, FAULT_RULES } = require('./e4RuleEngine');
const { correlateRuleHits } = require('./e4Correlator');
const { classifyAllGroups } = require('./e4Classifier');

/**
 * Analyzes an array of raw/extracted records purely in memory.
 */
function analyzeRecords(rawRecords, options = {}) {
  const filters = options.filters || {};

  // Step 1: Normalize & filter out malformed records safely
  const { validRecords, malformedCount, errors } = normalizeBatch(rawRecords);

  // Step 2 (Algorithm A): Linear Search filtering
  const searchResult = linearSearchRecords(validRecords, filters);

  // Step 3 (Algorithm B): Rule-Based Detection
  const ruleHits = evaluateAllRecords(searchResult.matches, options.rules || FAULT_RULES);

  // Step 4 (Algorithms C, D, E): HashMap + Merge Sort + Sliding Window & Deque
  const correlatedGroups = correlateRuleHits(ruleHits);

  // Step 5 (Algorithm F): If-Else Classification, Severity & Evidence
  const diagnoses = classifyAllGroups(correlatedGroups);

  return {
    success: true,
    summary: {
      total_records_received: Array.isArray(rawRecords) ? rawRecords.length : 0,
      valid_records: validRecords.length,
      malformed_skipped: malformedCount,
      filtered_records: searchResult.matchCount,
      total_rule_hits: ruleHits.length,
      correlated_groups: correlatedGroups.length,
      faults_detected: diagnoses.length
    },
    diagnoses,
    malformed_errors: errors
  };
}

/**
 * Resolves E1 `FaultRule.rule_id` values and optionally persists diagnoses into E1.
 */
async function saveDiagnosesToE1(diagnoses, fileId = null) {
  if (!Array.isArray(diagnoses) || diagnoses.length === 0) {
    return [];
  }

  const { FaultRule, Protocol, CaptureFile } = require('../../models');
  const FaultDiagnosisService = require('../FaultDiagnosisService');

  const [rules, protocols] = await Promise.all([
    FaultRule.find().lean(),
    Protocol.find().lean()
  ]);

  const ruleByCatalogue = {};
  const ruleByProtoName = {};
  const protoById = {};
  for (const p of protocols) {
    protoById[p.protocol_id] = p.protocol_name.toUpperCase();
  }
  for (const r of rules) {
    if (r.catalogue_fault_id) ruleByCatalogue[r.catalogue_fault_id] = r;
    const pName = protoById[r.protocol_id];
    if (pName && !ruleByProtoName[pName]) ruleByProtoName[pName] = r;
  }

  const saved = [];
  for (let i = 0; i < diagnoses.length; i++) {
    const d = diagnoses[i];
    const matchedRule =
      (d.catalogue_fault_id && ruleByCatalogue[d.catalogue_fault_id]) ||
      ruleByProtoName[d.protocol_name] ||
      rules[0];

    const evidences = d.evidence_log_ids.length > 0
      ? d.evidence_log_ids.slice(0, 10).map((logId) => ({
          log_id: logId,
          evidence_description: `[E4 ${d.catalogue_fault_id || ''}] Log #${logId}: ${d.description}`
        }))
      : [{
          log_id: null,
          evidence_description: d.evidence_description
        }];

    const created = await FaultDiagnosisService.submitDiagnosis({
      file_id: fileId || null,
      rule_id: matchedRule ? matchedRule.rule_id : 1,
      protocol_name: d.protocol_name,
      fault_name: d.fault_name,
      severity: d.severity,
      description: d.description,
      remediation: d.remediation,
      source_ip: d.source_ip,
      destination_ip: d.destination_ip,
      status: d.status || 'ACTIVE',
      evidences
    });

    saved.push(created);
  }

  if (fileId && saved.length > 0) {
    await CaptureFile.updateOne(
      { file_id: Number(fileId) },
      {
        $set: {
          detected_fault: diagnoses[0].fault_name,
          fault_severity: diagnoses[0].severity,
          diagnostic_reason: diagnoses.map((x) => `[${x.severity}] ${x.fault_name}`).join(' | ')
        }
      }
    );
  }

  return saved;
}

/**
 * Fetches extracted records from Engine E1 (MongoDB), runs full E4 analysis,
 * and optionally saves resulting diagnoses back into Engine E1.
 */
async function analyzeFromE1(filters = {}, options = {}) {
  const { validRecords, malformedCount, errors } = await fetchRecordsFromE1({
    file_id: filters.file_id,
    protocol_name: filters.protocol_name,
    limit: options.limit
  });

  const searchResult = linearSearchRecords(validRecords, filters);
  const ruleHits = evaluateAllRecords(searchResult.matches, options.rules || FAULT_RULES);
  const correlatedGroups = correlateRuleHits(ruleHits);
  const diagnoses = classifyAllGroups(correlatedGroups);

  let savedDiagnoses = [];
  if (options.saveToE1 && diagnoses.length > 0) {
    savedDiagnoses = await saveDiagnosesToE1(diagnoses, filters.file_id || null);
  }

  return {
    success: true,
    summary: {
      total_records_received: validRecords.length + malformedCount,
      valid_records: validRecords.length,
      malformed_skipped: malformedCount,
      filtered_records: searchResult.matchCount,
      total_rule_hits: ruleHits.length,
      correlated_groups: correlatedGroups.length,
      faults_detected: diagnoses.length,
      saved_to_e1_count: savedDiagnoses.length
    },
    diagnoses,
    saved_diagnoses: options.saveToE1 ? savedDiagnoses : undefined,
    malformed_errors: errors
  };
}

module.exports = {
  analyzeRecords,
  analyzeFromE1,
  saveDiagnosesToE1
};

// Standalone CLI runner:
//   node services/e4/e4Engine.js
//   node services/e4/e4Engine.js --fileId 1 [--protocol DNS]
if (require.main === module) {
  const args = process.argv.slice(2);
  const getArg = (flag) => {
    const idx = args.indexOf(flag);
    return idx !== -1 && args[idx + 1] ? args[idx + 1] : null;
  };

  const fileIdArg = getArg('--fileId');
  const protoArg = getArg('--protocol');

  (async () => {
    if (fileIdArg) {
      const { connectDatabase, closeConnection } = require('../../config/database');
      try {
        await connectDatabase();
        const result = await analyzeFromE1(
          { file_id: Number(fileIdArg), protocol_name: protoArg || undefined },
          { saveToE1: false }
        );
        console.log('--- E4 Engine CLI (MongoDB E1 Analysis) ---');
        console.log(JSON.stringify(result, null, 2));
      } finally {
        await closeConnection();
      }
    } else {
      const sampleRecords = [
        { log_id: 1, protocol_name: 'DHCP', timestamp: '2026-12-15T10:00:00Z', connection_detail: { source_ip: '192.168.0.3', destination_ip: '192.168.0.1' }, protocol_detail: { message_type: 'REQUEST' } },
        { log_id: 2, protocol_name: 'SNMP', timestamp: '2026-12-15T10:00:02Z', connection_detail: { source_ip: '10.0.0.12', destination_ip: '10.0.0.1' }, protocol_detail: { community: 'public', pdu_type: 'GetRequest' } },
        { log_id: 3, protocol_name: 'HTTP', timestamp: '2026-12-15T10:00:05Z', connection_detail: { source_ip: '10.0.0.5', destination_ip: '93.184.216.34' }, protocol_detail: { method: 'GET', uri: '/login', status_code: 200 } }
      ];
      const result = analyzeRecords(sampleRecords, { filters: { protocol_name: protoArg || undefined } });
      console.log('--- E4 Engine CLI (Standalone In-Memory Demo) ---');
      console.log(JSON.stringify(result, null, 2));
    }
  })().catch((err) => {
    console.error('[E4 CLI Error]', err.message);
    process.exit(1);
  });
}
