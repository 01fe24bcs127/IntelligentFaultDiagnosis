/**
 * Engine E4 - Module 1: Data Adapter (Modular E1 Data-Access & Normalizer)
 *
 * Purpose:
 * - Bridges Engine E1 (stored records) and Engine E4 (fault analysis algorithms).
 * - Converts raw database documents or in-memory test objects into one consistent shape.
 * - Safely skips malformed, null, or incomplete records without crashing.
 * - Does NOT assume Zeek-specific fields like `uid`.
 */

const {
  LogRecord,
  ConnectionDetail,
  Protocol,
  PerformanceMetric,
  DhcpDetail,
  DnsDetail,
  DnssecDetail,
  FtpDetail,
  HttpDetail,
  SmtpDetail,
  SnmpDetail
} = require('../../models');

const PROTO_DETAIL_MODELS = {
  DHCP: DhcpDetail,
  DNS: DnsDetail,
  DNSSEC: DnssecDetail,
  FTP: FtpDetail,
  HTTP: HttpDetail,
  SMTP: SmtpDetail,
  SNMP: SnmpDetail
};

const SUPPORTED_PROTOCOLS = new Set([
  'HTTP',
  'FTP',
  'DNS',
  'DNSSEC',
  'DHCP',
  'SMTP',
  'SNMP'
]);

/**
 * Safely parses `log_data` if it contains a JSON object string.
 * Returns {} for plain text lines or invalid JSON.
 */
function tryParseJson(value) {
  if (!value || typeof value !== 'string') return {};
  const trimmed = value.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return {};
  try {
    const parsed = JSON.parse(trimmed);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/**
 * Safely converts a Date, ISO string, or epoch number (seconds or ms) into { date, ms }.
 * Returns { date: null, ms: null } when missing or invalid.
 */
function normalizeTimestamp(value) {
  if (value === undefined || value === null || value === '') {
    return { date: null, ms: null };
  }

  if (value instanceof Date) {
    const ms = value.getTime();
    return Number.isNaN(ms) ? { date: null, ms: null } : { date: value, ms };
  }

  if (typeof value === 'number' && Number.isFinite(value)) {
    const ms = value > 1e12 ? value : Math.round(value * 1000);
    const date = new Date(ms);
    return Number.isNaN(date.getTime()) ? { date: null, ms: null } : { date, ms };
  }

  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return { date: null, ms: null };

    const numeric = Number(trimmed);
    if (Number.isFinite(numeric)) {
      const ms = numeric > 1e12 ? numeric : Math.round(numeric * 1000);
      const date = new Date(ms);
      return Number.isNaN(date.getTime()) ? { date: null, ms: null } : { date, ms };
    }

    const parsedDate = new Date(trimmed);
    const ms = parsedDate.getTime();
    return Number.isNaN(ms) ? { date: null, ms: null } : { date: parsedDate, ms };
  }

  return { date: null, ms: null };
}

function toOptionalString(val) {
  if (val === undefined || val === null) return null;
  const s = String(val).trim();
  if (!s || s === '-' || s === '(empty)') return null;
  return s;
}

function toOptionalPort(val) {
  if (val === undefined || val === null || val === '') return null;
  const n = Number(val);
  if (Number.isInteger(n) && n >= 0 && n <= 65535) return n;
  return null;
}

/**
 * Normalizes a single raw record (from E1 DB or direct API/test input).
 * Returns null if the record is malformed (not an object, or missing protocol & details).
 */
function normalizeRecord(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }

  const rawProto =
    raw.protocol_name ||
    raw.protocol ||
    (raw.protocol && raw.protocol.protocol_name) ||
    '';
  const protocolName = String(rawProto).trim().toUpperCase();

  if (!protocolName || !SUPPORTED_PROTOCOLS.has(protocolName)) {
    return null;
  }

  const conn =
    (raw.connection_detail && typeof raw.connection_detail === 'object' ? raw.connection_detail : null) ||
    (raw.connection_data && typeof raw.connection_data === 'object' ? raw.connection_data : null) ||
    raw;

  const jsonFromLogData = tryParseJson(raw.log_data);

  const explicitDetails =
    (raw.protocol_detail && typeof raw.protocol_detail === 'object' ? raw.protocol_detail : null) ||
    (raw.protocol_details && typeof raw.protocol_details === 'object' ? raw.protocol_details : null) ||
    (raw.details && typeof raw.details === 'object' ? raw.details : null) ||
    {};

  // Merge parsed log_data JSON first, then let explicit protocol_detail override it
  const mergedDetails = { ...jsonFromLogData, ...explicitDetails };

  const { date, ms } = normalizeTimestamp(
    raw.timestamp !== undefined ? raw.timestamp : jsonFromLogData.ts
  );

  const rawMetrics = Array.isArray(raw.performance_metrics)
    ? raw.performance_metrics
    : Array.isArray(raw.metrics)
      ? raw.metrics
      : [];

  return {
    log_id: raw.log_id !== undefined && raw.log_id !== null ? Number(raw.log_id) : null,
    file_id: raw.file_id !== undefined && raw.file_id !== null ? Number(raw.file_id) : null,
    protocol_name: protocolName,
    timestamp: date,
    timestamp_ms: ms,
    event_type: toOptionalString(raw.event_type),
    source_ip: toOptionalString(conn.source_ip || conn['id.orig_h'] || jsonFromLogData['id.orig_h'] || jsonFromLogData.client_addr),
    source_port: toOptionalPort(conn.source_port ?? conn['id.orig_p'] ?? jsonFromLogData['id.orig_p']),
    destination_ip: toOptionalString(conn.destination_ip || conn['id.resp_h'] || jsonFromLogData['id.resp_h'] || jsonFromLogData.server_addr),
    destination_port: toOptionalPort(conn.destination_port ?? conn['id.resp_p'] ?? jsonFromLogData['id.resp_p']),
    transport_protocol: toOptionalString(conn.transport_protocol || conn.proto || jsonFromLogData.proto),
    details: mergedDetails,
    metrics: rawMetrics,
    log_data: typeof raw.log_data === 'string' ? raw.log_data : ''
  };
}

/**
 * Normalizes an array of raw records and counts malformed items safely.
 */
function normalizeBatch(rawRecords) {
  if (!Array.isArray(rawRecords)) {
    return { validRecords: [], malformedCount: 0, errors: ['Input records must be an array.'] };
  }

  const validRecords = [];
  let malformedCount = 0;
  const errors = [];

  for (let i = 0; i < rawRecords.length; i++) {
    const normalized = normalizeRecord(rawRecords[i]);
    if (!normalized) {
      malformedCount++;
      errors.push(`Record at index ${i} skipped (malformed or unsupported protocol).`);
      continue;
    }
    validRecords.push(normalized);
  }

  return { validRecords, malformedCount, errors };
}

/**
 * Fetches extracted protocol records from Engine E1 (MongoDB) and normalizes them.
 * Keeps database queries isolated inside this adapter module.
 */
async function fetchRecordsFromE1(filters = {}) {
  const query = {};

  if (filters.file_id !== undefined && filters.file_id !== null) {
    query.file_id = Number(filters.file_id);
  }

  const protocols = await Protocol.find().lean();
  const protoById = {};
  const protoByName = {};
  for (const p of protocols) {
    protoById[p.protocol_id] = p.protocol_name.toUpperCase();
    protoByName[p.protocol_name.toUpperCase()] = p.protocol_id;
  }

  if (filters.protocol_name) {
    const targetId = protoByName[String(filters.protocol_name).trim().toUpperCase()];
    if (!targetId) {
      return { validRecords: [], malformedCount: 0, errors: [] };
    }
    query.protocol_id = targetId;
  }

  const limit = Math.min(2000, Math.max(1, Number(filters.limit) || 500));
  const logs = await LogRecord.find(query).sort({ log_id: 1 }).limit(limit).lean();

  if (logs.length === 0) {
    return { validRecords: [], malformedCount: 0, errors: [] };
  }

  const logIds = logs.map((l) => l.log_id);

  // Batch-load ConnectionDetails and PerformanceMetrics for these log_ids
  const [conns, metrics] = await Promise.all([
    ConnectionDetail.find({ log_id: { $in: logIds } }).lean(),
    PerformanceMetric.find({ log_id: { $in: logIds } }).lean()
  ]);

  const connMap = {};
  for (const c of conns) connMap[c.log_id] = c;

  const metricMap = {};
  for (const m of metrics) {
    if (!metricMap[m.log_id]) metricMap[m.log_id] = [];
    metricMap[m.log_id].push(m);
  }

  // Group logIds by protocol so we fetch each *_details collection in one batch
  const logIdsByProto = {};
  for (const l of logs) {
    const pName = protoById[l.protocol_id];
    if (!pName || !PROTO_DETAIL_MODELS[pName]) continue;
    if (!logIdsByProto[pName]) logIdsByProto[pName] = [];
    logIdsByProto[pName].push(l.log_id);
  }

  const detailMap = {};
  await Promise.all(
    Object.entries(logIdsByProto).map(async ([pName, ids]) => {
      const DetailModel = PROTO_DETAIL_MODELS[pName];
      const docs = await DetailModel.find({ log_id: { $in: ids } }).lean();
      for (const d of docs) {
        detailMap[d.log_id] = d;
      }
    })
  );

  const enrichedRaw = logs.map((l) => ({
    ...l,
    protocol_name: protoById[l.protocol_id] || null,
    connection_detail: connMap[l.log_id] || null,
    protocol_detail: detailMap[l.log_id] || {},
    performance_metrics: metricMap[l.log_id] || []
  }));

  return normalizeBatch(enrichedRaw);
}

module.exports = {
  SUPPORTED_PROTOCOLS,
  tryParseJson,
  normalizeTimestamp,
  normalizeRecord,
  normalizeBatch,
  fetchRecordsFromE1
};

// Standalone quick check when run directly: node services/e4/e4DataAdapter.js
if (require.main === module) {
  const sampleInput = [
    {
      log_id: 1,
      file_id: 10,
      protocol_name: 'http',
      timestamp: '2026-12-15T10:00:00Z',
      connection_detail: {
        source_ip: '192.168.0.9',
        source_port: 57322,
        destination_ip: '192.150.187.12',
        destination_port: 80,
        transport_protocol: 'TCP'
      },
      protocol_detail: { method: 'GET', uri: '/%', status_code: 400 }
    },
    null,
    { log_id: 2, protocol_name: 'UNKNOWN_PROTO' },
    {
      log_id: 3,
      protocol_name: 'DNS',
      timestamp: 1607454771.646333,
      log_data: '{"id.orig_h":"10.0.0.5","id.resp_h":"8.8.8.8","rcode_name":"NXDOMAIN","query":"bad.local"}'
    }
  ];

  console.log('--- E4 Module 1 (e4DataAdapter) Self-Check ---');
  console.log(JSON.stringify(normalizeBatch(sampleInput), null, 2));
}
