/**
 * Engine E4 - Module 2: Linear Search Filter (Algorithm A)
 *
 * Purpose:
 * - Filters normalized protocol records sequentially based on search criteria
 *   (protocol_name, file_id, source_ip, destination_ip, start_time, end_time).
 * - Implements Linear Search explicitly without mutating the input array.
 * - Safely handles missing fields and null/malformed entries.
 */

const { normalizeTimestamp } = require('./e4DataAdapter');

/**
 * Checks whether a single normalized record matches all provided criteria.
 */
function matchesCriteria(record, criteria = {}) {
  if (!record || typeof record !== 'object') {
    return false;
  }

  if (criteria.protocol_name) {
    const targetProto = String(criteria.protocol_name).trim().toUpperCase();
    const recordProto = String(record.protocol_name || '').trim().toUpperCase();
    if (recordProto !== targetProto) {
      return false;
    }
  }

  if (criteria.file_id !== undefined && criteria.file_id !== null && criteria.file_id !== '') {
    if (Number(record.file_id) !== Number(criteria.file_id)) {
      return false;
    }
  }

  if (criteria.source_ip) {
    const targetSrc = String(criteria.source_ip).trim();
    if (!record.source_ip || record.source_ip !== targetSrc) {
      return false;
    }
  }

  if (criteria.destination_ip) {
    const targetDst = String(criteria.destination_ip).trim();
    if (!record.destination_ip || record.destination_ip !== targetDst) {
      return false;
    }
  }

  if (criteria.startMs !== null && criteria.startMs !== undefined) {
    if (record.timestamp_ms === null || record.timestamp_ms === undefined || record.timestamp_ms < criteria.startMs) {
      return false;
    }
  }

  if (criteria.endMs !== null && criteria.endMs !== undefined) {
    if (record.timestamp_ms === null || record.timestamp_ms === undefined || record.timestamp_ms > criteria.endMs) {
      return false;
    }
  }

  return true;
}

/**
 * Algorithm A: Linear Search across an array of normalized records.
 * Time Complexity: O(n), Space Complexity: O(k) where k is the number of matches.
 */
function linearSearchRecords(records, criteria = {}) {
  if (!Array.isArray(records) || records.length === 0) {
    return {
      matches: [],
      scannedCount: 0,
      matchCount: 0
    };
  }

  const startParsed = normalizeTimestamp(criteria.start_time);
  const endParsed = normalizeTimestamp(criteria.end_time);

  const normalizedCriteria = {
    protocol_name: criteria.protocol_name || null,
    file_id: criteria.file_id,
    source_ip: criteria.source_ip || null,
    destination_ip: criteria.destination_ip || null,
    startMs: startParsed.ms,
    endMs: endParsed.ms
  };

  const matches = [];
  let scannedCount = 0;

  // Sequential scan from index 0 to records.length - 1
  for (let i = 0; i < records.length; i++) {
    scannedCount++;
    const currentRecord = records[i];
    if (matchesCriteria(currentRecord, normalizedCriteria)) {
      matches.push(currentRecord);
    }
  }

  return {
    matches,
    scannedCount,
    matchCount: matches.length
  };
}

/**
 * Finds the first record with a specific log_id using Linear Search.
 * Returns null if not found.
 */
function linearSearchByLogId(records, targetLogId) {
  if (!Array.isArray(records) || targetLogId === undefined || targetLogId === null) {
    return null;
  }

  const target = Number(targetLogId);
  for (let i = 0; i < records.length; i++) {
    const rec = records[i];
    if (rec && Number(rec.log_id) === target) {
      return rec;
    }
  }

  return null;
}

module.exports = {
  matchesCriteria,
  linearSearchRecords,
  linearSearchByLogId
};

// Standalone quick check: node services/e4/e4LinearSearch.js
if (require.main === module) {
  const { normalizeBatch } = require('./e4DataAdapter');

  const rawSample = [
    { log_id: 1, file_id: 5, protocol_name: 'DNS', timestamp: '2026-12-15T10:00:00Z', connection_detail: { source_ip: '10.0.0.2', destination_ip: '8.8.8.8' } },
    { log_id: 2, file_id: 5, protocol_name: 'HTTP', timestamp: '2026-12-15T10:00:10Z', connection_detail: { source_ip: '10.0.0.5', destination_ip: '93.184.216.34' } },
    { log_id: 3, file_id: 5, protocol_name: 'DNS', timestamp: '2026-12-15T10:00:30Z', connection_detail: { source_ip: '10.0.0.2', destination_ip: '8.8.8.8' } },
    { log_id: 4, file_id: 6, protocol_name: 'DNS', timestamp: '2026-12-15T10:05:00Z', connection_detail: { source_ip: '10.0.0.9', destination_ip: '8.8.8.8' } },
    { log_id: 5, file_id: 5, protocol_name: 'DHCP', timestamp: null } // missing timestamp & IP
  ];

  const { validRecords } = normalizeBatch(rawSample);

  const dnsResult = linearSearchRecords(validRecords, {
    protocol_name: 'DNS',
    source_ip: '10.0.0.2',
    start_time: '2026-12-15T09:59:00Z',
    end_time: '2026-12-15T10:01:00Z'
  });

  console.log('--- E4 Module 2 (e4LinearSearch) Self-Check ---');
  console.log('Scanned:', dnsResult.scannedCount, '| Matched:', dnsResult.matchCount);
  console.log('Matched log_ids:', dnsResult.matches.map((r) => r.log_id));
  console.log('Find log_id=4:', linearSearchByLogId(validRecords, 4)?.protocol_name || null);
}
