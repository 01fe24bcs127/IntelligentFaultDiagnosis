/**
 * Log Analysis & Fault Detection Pipeline Service
 * Supports:
 * 1. Zeek TSV .log files (dhcp.log, dns.log, http.log, ftp.log, snmp.log, smtp.log, conn.log, files.log, weird.log, analyzer.log, websocket.log, ocsp.log, etc.)
 * 2. Packet Capture .log files (backend/data/logs/7protocols format)
 * 3. Generic plaintext network .log files
 *
 * Detects the dominant protocol, evaluates all 35 fault catalogue rules + packet anomalies,
 * persists parsed records and diagnoses to MongoDB, and updates CaptureFile status.
 */
const fs = require('fs').promises;
const path = require('path');
const {
  CaptureFile,
  Protocol,
  LogRecord,
  ConnectionDetail,
  PerformanceMetric,
  DhcpDetail,
  DnsDetail,
  DnssecDetail,
  FtpDetail,
  HttpDetail,
  SmtpDetail,
  SnmpDetail,
  FaultRule,
  FaultDiagnosis,
  DiagnosisEvidence,
  Counter
} = require('../models');
const { parseZeekLogFile } = require('./zeek/ZeekLogParser');
const { parsePacketLine, deriveProtocolDetails } = require('./PacketLogParser');
const { analyzeRecords: runE4AnalyzeRecords } = require('./e4/e4Engine');
const { analyzeDhcp } = require('./e2/analyzers/dhcpAnalyzer');
const { analyzeDns } = require('./e2/analyzers/dnsAnalyzer');
const { analyzeHttp } = require('./e2/analyzers/httpAnalyzer');
const { analyzeFtp } = require('./e2/analyzers/ftpAnalyzer');
const { analyzeSmtp } = require('./e2/analyzers/smtpAnalyzer');
const { analyzeSnmp } = require('./e2/analyzers/snmpAnalyzer');
const { analyzeDnssec } = require('./e2/analyzers/dnssecAnalyzer');

const PROTO_MODEL_MAP = {
  DHCP: DhcpDetail,
  DNS: DnsDetail,
  DNSSEC: DnssecDetail,
  FTP: FtpDetail,
  HTTP: HttpDetail,
  SMTP: SmtpDetail,
  SNMP: SnmpDetail
};

const SEVERITY_RANK = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  NONE: 0
};

const MAX_STORED_LOG_RECORDS = 500;
let countersSynced = false;

async function ensureCountersSynced() {
  if (countersSynced) return;
  const checks = [
    { name: 'file_id', Model: CaptureFile, field: 'file_id' },
    { name: 'log_id', Model: LogRecord, field: 'log_id' },
    { name: 'connection_id', Model: ConnectionDetail, field: 'connection_id' },
    { name: 'metric_id', Model: PerformanceMetric, field: 'metric_id' },
    { name: 'diagnosis_id', Model: FaultDiagnosis, field: 'diagnosis_id' },
    { name: 'evidence_id', Model: DiagnosisEvidence, field: 'evidence_id' }
  ];

  for (const { name, Model, field } of checks) {
    const latest = await Model.findOne().sort({ [field]: -1 }).select(field).lean();
    const maxVal = latest ? Number(latest[field]) || 0 : 0;
    await Counter.findByIdAndUpdate(
      name,
      { $max: { seq: maxVal } },
      { upsert: true }
    );
  }
  countersSynced = true;
}

async function reserveSequenceRange(name, count) {
  if (count <= 0) return 0;
  await ensureCountersSynced();
  const doc = await Counter.findByIdAndUpdate(
    name,
    { $inc: { seq: count } },
    { new: true, upsert: true }
  );
  return doc.seq - count + 1;
}

function toValidDate(val) {
  if (val instanceof Date && !Number.isNaN(val.getTime())) return val;
  if (typeof val === 'number' && Number.isFinite(val)) {
    return new Date(val > 1e12 ? val : val * 1000);
  }
  if (typeof val === 'string' && val.trim()) {
    const num = Number(val);
    if (Number.isFinite(num)) {
      return new Date(num > 1e12 ? num : num * 1000);
    }
    const d = new Date(val);
    if (!Number.isNaN(d.getTime())) return d;
  }
  return new Date();
}

function safePort(val) {
  const n = Number(val);
  if (Number.isInteger(n) && n >= 0 && n <= 65535) return n;
  return 0;
}

function safeIp(val) {
  if (typeof val === 'string' && val.trim() && val !== '-' && val !== '(empty)') {
    return val.trim();
  }
  return '0.0.0.0';
}

function extractZeekHeaderMeta(content) {
  const lines = content.split(/\r?\n/, 30);
  let zeekPath = null;
  let hasFields = false;
  for (const line of lines) {
    if (line.startsWith('#path')) {
      const m = line.match(/^#path\s+(.+)$/);
      if (m) zeekPath = m[1].trim().toLowerCase();
    } else if (line.startsWith('#fields')) {
      hasFields = true;
    }
  }
  return { isZeek: Boolean(zeekPath || hasFields), zeekPath };
}

function inferProtocolFromPorts(origPort, respPort, serviceOrTag = '', fileName = '') {
  const s = `${serviceOrTag} ${fileName}`.toLowerCase();
  const p1 = Number(origPort);
  const p2 = Number(respPort);
  const ports = [p1, p2];

  if (s.includes('dnssec') || s.includes('dnskey') || s.includes('rrsig') || s.includes('nsec3') || /\bnsec\b/.test(s)) {
    return 'DNSSEC';
  }
  if (s.includes('dhcp') || ports.includes(67) || ports.includes(68)) return 'DHCP';
  if (s.includes('dns') || ports.includes(53)) return 'DNS';
  if (s.includes('http') || s.includes('websocket') || s.includes('ocsp') || ports.includes(80) || ports.includes(8080) || ports.includes(8001) || ports.includes(443)) return 'HTTP';
  if (s.includes('ftp') || ports.includes(21) || ports.includes(20)) return 'FTP';
  if (s.includes('smtp') || ports.includes(25) || ports.includes(465) || ports.includes(587)) return 'SMTP';
  if (s.includes('snmp') || ports.includes(161) || ports.includes(162)) return 'SNMP';
  return null;
}

function detectZeekProtocol(zeekPath, records, fileName) {
  const fname = (fileName || '').toLowerCase();

  if (zeekPath === 'dhcp') return 'DHCP';
  if (zeekPath === 'http' || zeekPath === 'websocket' || zeekPath === 'ocsp' || zeekPath === 'pe') return 'HTTP';
  if (zeekPath === 'ftp') return 'FTP';
  if (zeekPath === 'smtp') return 'SMTP';
  if (zeekPath === 'snmp') return 'SNMP';
  if (zeekPath === 'packet_filter') return 'Packet Filter';
  if (zeekPath === 'reporter') return 'Zeek Reporter';

  if (zeekPath === 'dns') {
    const hasDnssecEvidence = records.some((r) => {
      const qt = String(r.qtype_name || '').toUpperCase();
      if (['DNSKEY', 'DS', 'RRSIG', 'NSEC', 'NSEC3'].includes(qt)) return true;
      const ans = Array.isArray(r.answers) ? r.answers.join(' ') : String(r.answers || '');
      return /\b(DNSKEY|DS|RRSIG|NSEC|NSEC3)\b/i.test(ans);
    });
    if (hasDnssecEvidence || /dnssec|dnskey|rrsig|nsec/.test(fname)) {
      return 'DNSSEC';
    }
    return 'DNS';
  }

  const counts = {};
  const bump = (proto) => {
    if (!proto) return;
    counts[proto] = (counts[proto] || 0) + 1;
  };

  for (const r of records) {
    if (zeekPath === 'conn') {
      bump(inferProtocolFromPorts(r['id.orig_p'], r['id.resp_p'], r.service || '', fname));
    } else if (zeekPath === 'files') {
      bump(inferProtocolFromPorts(r['id.orig_p'], r['id.resp_p'], r.source || '', fname));
    } else if (zeekPath === 'weird') {
      bump(inferProtocolFromPorts(r['id.orig_p'], r['id.resp_p'], `${r.source || ''} ${r.name || ''}`, fname));
    } else if (zeekPath === 'analyzer') {
      bump(inferProtocolFromPorts(r['id.orig_p'], r['id.resp_p'], r.analyzer_name || '', fname));
    } else {
      bump(inferProtocolFromPorts(r['id.orig_p'], r['id.resp_p'], `${r.service || ''} ${r.source || ''}`, fname));
    }
  }

  const ranked = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  if (ranked.length > 0) return ranked[0][0];

  const fromName = inferProtocolFromPorts(null, null, zeekPath || '', fname);
  return fromName || 'HTTP';
}

function buildFaultEntry({
  catalogueId,
  protocol,
  faultName,
  severity,
  description,
  remediation,
  sourceIp = '',
  destinationIp = '',
  confidenceScore = 0.94,
  evidenceSummary = ''
}) {
  return {
    catalogueId,
    protocol,
    faultName,
    severity: severity.toUpperCase(),
    description,
    remediation,
    sourceIp: safeIp(sourceIp) === '0.0.0.0' ? '' : safeIp(sourceIp),
    destinationIp: safeIp(destinationIp) === '0.0.0.0' ? '' : safeIp(destinationIp),
    confidenceScore,
    evidenceSummary: evidenceSummary || description
  };
}

function analyzeZeekFaults(zeekPath, detectedProtocol, records) {
  const faults = [];
  const addFault = (entry) => {
    const existing = faults.find((f) => f.catalogueId === entry.catalogueId && f.faultName === entry.faultName);
    if (!existing) {
      faults.push(entry);
    } else if (SEVERITY_RANK[entry.severity] > SEVERITY_RANK[existing.severity]) {
      existing.severity = entry.severity;
      existing.description = entry.description;
    }
  };

  // --- DHCP (dhcp.log & conn.log) ---
  if (zeekPath === 'dhcp') {
    const nakRecords = [];
    const declineRecords = [];
    const incompleteRecords = [];
    const offerServers = new Set();

    for (const r of records) {
      const msgTypes = (Array.isArray(r.msg_types) ? r.msg_types : [r.msg_types])
        .filter(Boolean)
        .map((m) => String(m).toUpperCase());

      if (msgTypes.includes('NAK')) nakRecords.push(r);
      if (msgTypes.includes('DECLINE')) declineRecords.push(r);

      const hasRequestOrDiscover = msgTypes.includes('DISCOVER') || msgTypes.includes('REQUEST');
      const hasOfferOrAck = msgTypes.includes('OFFER') || msgTypes.includes('ACK');
      if (hasOfferOrAck && r.server_addr) {
        offerServers.add(String(r.server_addr));
      }
      if (hasRequestOrDiscover && !hasOfferOrAck && !r.server_addr && !r.assigned_addr) {
        incompleteRecords.push(r);
      }
    }

    if (nakRecords.length > 0) {
      const sev = nakRecords.length >= 5 ? 'CRITICAL' : 'HIGH';
      const sample = nakRecords[0];
      addFault(buildFaultEntry({
        catalogueId: 'DHCP-03',
        protocol: 'DHCP',
        faultName: 'DHCP NAK received',
        severity: sev,
        description: `DHCP server ${sample.server_addr || 'unknown'} refused lease request from ${sample.mac || sample.client_addr || 'client'} (${nakRecords.length} NAK record(s)).`,
        remediation: 'Verify DHCP scope subnet configuration, pool availability, and client lease validity.',
        sourceIp: sample.client_addr,
        destinationIp: sample.server_addr
      }));
    }
    if (incompleteRecords.length > 0) {
      const sample = incompleteRecords[0];
      addFault(buildFaultEntry({
        catalogueId: 'DHCP-01',
        protocol: 'DHCP',
        faultName: 'Incomplete DHCP exchange (no OFFER/ACK)',
        severity: 'HIGH',
        description: `Client ${sample.mac || sample.client_addr || 'unknown'} sent ${Array.isArray(sample.msg_types) ? sample.msg_types.join(',') : sample.msg_types} with no server OFFER/ACK or IP lease granted (${incompleteRecords.length} record(s)).`,
        remediation: 'Check DHCP server reachability, relay agent configuration, and address pool exhaustion.',
        sourceIp: sample.client_addr,
        destinationIp: sample.server_addr
      }));
    }
    if (offerServers.size > 1) {
      addFault(buildFaultEntry({
        catalogueId: 'DHCP-04',
        protocol: 'DHCP',
        faultName: 'Rogue / multiple DHCP servers',
        severity: 'HIGH',
        description: `Multiple DHCP servers (${Array.from(offerServers).join(', ')}) detected issuing leases on the same subnet.`,
        remediation: 'Enable DHCP snooping on access switches and remove unauthorized DHCP servers.'
      }));
    }
    if (declineRecords.length > 0) {
      const sev = declineRecords.length >= 3 ? 'HIGH' : 'MEDIUM';
      const sample = declineRecords[0];
      addFault(buildFaultEntry({
        catalogueId: 'DHCP-05',
        protocol: 'DHCP',
        faultName: 'Address conflict (DECLINE)',
        severity: sev,
        description: `Client ${sample.mac || sample.client_addr || 'unknown'} declined IP ${sample.requested_addr || sample.assigned_addr || ''} due to address conflict (${declineRecords.length} record(s)).`,
        remediation: 'Check for duplicate static IPs or stale ARP entries on the subnet.',
        sourceIp: sample.client_addr
      }));
    }
  }

  // --- DNS & DNSSEC (dns.log) ---
  if (zeekPath === 'dns') {
    const nxdomainRecords = [];
    const unansweredRecords = [];
    const hugeTtlRecords = [];
    const noRecursionRecords = [];
    const deprecatedAlgoRecords = [];
    const weakDigestRecords = [];
    const shortDnssecTtlRecords = [];
    const nxdomainNoProofRecords = [];

    for (const r of records) {
      const rcode = String(r.rcode_name || '').toUpperCase();
      const qtype = String(r.qtype_name || '').toUpperCase();
      const answers = Array.isArray(r.answers) ? r.answers : [];
      const ttls = Array.isArray(r.TTLs) ? r.TTLs.map(Number).filter(Number.isFinite) : [];
      const answerStr = answers.join(' ');
      const isDnssecRecord =
        detectedProtocol === 'DNSSEC' ||
        ['DNSKEY', 'DS', 'RRSIG', 'NSEC', 'NSEC3'].includes(qtype) ||
        /\b(DNSKEY|DS|RRSIG|NSEC|NSEC3)\b/i.test(answerStr);

      if (rcode === 'NXDOMAIN') {
        nxdomainRecords.push(r);
        if (isDnssecRecord && answers.length === 0) {
          nxdomainNoProofRecords.push(r);
        }
      }

      if (!r.rcode_name && r.rtt == null) {
        unansweredRecords.push({ record: r, isDnssec: isDnssecRecord });
      }

      if (ttls.some((t) => t > 86400)) {
        hugeTtlRecords.push(r);
      }

      if (r.RD === true && r.RA === false) {
        noRecursionRecords.push(r);
      }

      if (['DNSKEY', 'DS'].includes(qtype) || /\b(?:DNSKEY|DS)\b/i.test(answerStr)) {
        for (const ans of answers) {
          const mAlgo = String(ans).match(/\b(?:DNSKEY|DS)\s+(\d+)(?:\s+(\d+))?/i);
          if (mAlgo) {
            const algo = Number(mAlgo[1]);
            const digest = mAlgo[2] !== undefined ? Number(mAlgo[2]) : null;
            if ([1, 3, 5, 6, 7].includes(algo)) {
              deprecatedAlgoRecords.push({ record: r, algo });
            }
            if (digest === 1) {
              weakDigestRecords.push(r);
            }
          }
        }
      }

      if (isDnssecRecord && ttls.some((t) => t > 0 && t < 60)) {
        shortDnssecTtlRecords.push(r);
      }
    }

    if (deprecatedAlgoRecords.length > 0) {
      const { record, algo } = deprecatedAlgoRecords[0];
      addFault(buildFaultEntry({
        catalogueId: 'DNSSEC-01',
        protocol: 'DNSSEC',
        faultName: 'Deprecated DNSSEC signing algorithm',
        severity: 'HIGH',
        description: `DNSSEC zone ${record.query || 'unknown'} uses deprecated algorithm ${algo} (${deprecatedAlgoRecords.length} record(s)).`,
        remediation: 'Upgrade DNSSEC signing algorithm to ECDSA P-256 (13), Ed25519 (15), or RSA/SHA-256 (8).',
        sourceIp: record['id.orig_h'],
        destinationIp: record['id.resp_h']
      }));
    }
    if (weakDigestRecords.length > 0) {
      const sample = weakDigestRecords[0];
      addFault(buildFaultEntry({
        catalogueId: 'DNSSEC-02',
        protocol: 'DNSSEC',
        faultName: 'Weak DS digest type (SHA-1)',
        severity: 'MEDIUM',
        description: `DS record for ${sample.query || 'unknown'} uses SHA-1 digest (type 1).`,
        remediation: 'Replace SHA-1 DS records with SHA-256 (digest type 2).',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
    if (shortDnssecTtlRecords.length > 0) {
      const sample = shortDnssecTtlRecords[0];
      addFault(buildFaultEntry({
        catalogueId: 'DNSSEC-03',
        protocol: 'DNSSEC',
        faultName: 'Very short TTL on DNSSEC records',
        severity: 'LOW',
        description: `DNSSEC records for ${sample.query || 'unknown'} have TTL < 60s (${shortDnssecTtlRecords.length} record(s)), causing frequent re-validation.`,
        remediation: 'Increase DNSSEC record TTLs to reduce validator load and cache churn.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
    if (nxdomainNoProofRecords.length > 0) {
      const sample = nxdomainNoProofRecords[0];
      addFault(buildFaultEntry({
        catalogueId: 'DNSSEC-05',
        protocol: 'DNSSEC',
        faultName: 'NXDOMAIN without denial-of-existence proof',
        severity: 'MEDIUM',
        description: `NXDOMAIN for ${sample.query || 'unknown'} without NSEC/NSEC3 proof records in answer.`,
        remediation: 'Verify zone signing and NSEC/NSEC3 chain integrity on authoritative nameservers.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }

    if (unansweredRecords.length > 0) {
      const dnssecUnanswered = unansweredRecords.filter((u) => u.isDnssec);
      if (dnssecUnanswered.length > 0 || detectedProtocol === 'DNSSEC') {
        const sample = (dnssecUnanswered[0] || unansweredRecords[0]).record;
        addFault(buildFaultEntry({
          catalogueId: 'DNSSEC-04',
          protocol: 'DNSSEC',
          faultName: 'Unanswered DNSSEC query',
          severity: 'HIGH',
          description: `No response from resolver ${sample['id.resp_h'] || ''} for DNSSEC query ${sample.query || 'unknown'} (${unansweredRecords.length} record(s)).`,
          remediation: 'Check EDNS0 buffer size, UDP fragmentation, and upstream resolver filtering.',
          sourceIp: sample['id.orig_h'],
          destinationIp: sample['id.resp_h']
        }));
      } else {
        const sample = unansweredRecords[0].record;
        addFault(buildFaultEntry({
          catalogueId: 'DNS-02',
          protocol: 'DNS',
          faultName: 'Unanswered DNS query (no response)',
          severity: 'HIGH',
          description: `No response from resolver ${sample['id.resp_h'] || 'unknown'} for query ${sample.query || 'unknown'} (${unansweredRecords.length} unanswered query/queries).`,
          remediation: 'Verify DNS resolver availability, UDP/TCP port 53 firewall rules, and network path.',
          sourceIp: sample['id.orig_h'],
          destinationIp: sample['id.resp_h']
        }));
      }
    }

    if (nxdomainRecords.length > 0 && nxdomainNoProofRecords.length === 0) {
      const sev = nxdomainRecords.length >= 5 ? 'HIGH' : 'MEDIUM';
      const sample = nxdomainRecords[0];
      addFault(buildFaultEntry({
        catalogueId: 'DNS-01',
        protocol: detectedProtocol,
        faultName: 'NXDOMAIN response (non-existent domain)',
        severity: sev,
        description: `NXDOMAIN returned for ${sample.query || 'unknown'} to client ${sample['id.orig_h'] || 'unknown'} (${nxdomainRecords.length} occurrence(s)).`,
        remediation: 'Check domain spelling, stale DNS records, or investigate potential DGA lookups.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }

    if (hugeTtlRecords.length > 0) {
      const sample = hugeTtlRecords[0];
      const maxTtl = Math.max(...(sample.TTLs || []).map(Number).filter(Number.isFinite));
      addFault(buildFaultEntry({
        catalogueId: 'DNS-03',
        protocol: detectedProtocol,
        faultName: 'Abnormal record TTL',
        severity: 'MEDIUM',
        description: `Abnormal TTL (${maxTtl}s) observed in DNS answer for ${sample.query || 'unknown'} (${hugeTtlRecords.length} record(s)).`,
        remediation: 'Audit authoritative DNS zone TTL values for misconfiguration or cache poisoning.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }

    if (noRecursionRecords.length > 0) {
      const sev = noRecursionRecords.length >= 10 ? 'MEDIUM' : 'LOW';
      const sample = noRecursionRecords[0];
      addFault(buildFaultEntry({
        catalogueId: 'DNS-05',
        protocol: detectedProtocol,
        faultName: 'Recursion requested but not available',
        severity: sev,
        description: `Resolver ${sample['id.resp_h'] || 'unknown'} returned RA=F while client ${sample['id.orig_h'] || 'unknown'} requested recursion RD=T (${noRecursionRecords.length} record(s)).`,
        remediation: 'Point clients to a recursive resolver or enable recursion for authorized internal subnets.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
  }

  // --- HTTP (http.log & websocket.log) ---
  if (zeekPath === 'http') {
    const err4xx5xx = [];
    const missingResp = [];

    for (const r of records) {
      const sc = r.status_code != null ? Number(r.status_code) : null;
      if (sc === null || sc === 0) {
        missingResp.push(r);
      } else if (sc >= 400) {
        err4xx5xx.push(r);
      }
    }

    if (missingResp.length > 0) {
      const sample = missingResp[0];
      addFault(buildFaultEntry({
        catalogueId: 'HTTP-03',
        protocol: 'HTTP',
        faultName: 'Missing or invalid HTTP response',
        severity: 'HIGH',
        description: `No valid HTTP status response for ${sample.method || 'REQUEST'} ${sample.uri || '/'} from ${sample['id.resp_h'] || 'server'} (${missingResp.length} record(s)).`,
        remediation: 'Inspect backend web server process health, TCP resets, and reverse proxy timeouts.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }

    if (err4xx5xx.length > 0) {
      const has5xx = err4xx5xx.some((r) => Number(r.status_code) >= 500);
      const errRate = records.length > 0 ? err4xx5xx.length / records.length : 0;
      const sev = has5xx || errRate > 0.2 ? 'HIGH' : 'MEDIUM';
      const sample = err4xx5xx[0];
      addFault(buildFaultEntry({
        catalogueId: 'HTTP-01',
        protocol: 'HTTP',
        faultName: 'HTTP error status (4xx/5xx)',
        severity: sev,
        description: `HTTP ${sample.status_code} (${sample.status_msg || 'Error'}) returned for ${sample.host || ''}${sample.uri || ''} (${err4xx5xx.length} error response(s)).`,
        remediation: 'Review HTTP server error logs, malformed request URIs, and upstream application status.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
  }

  // --- FTP (ftp.log) ---
  if (zeekPath === 'ftp') {
    const anonRecords = [];
    const retrByClient = {};
    const authFailRecords = [];

    for (const r of records) {
      const user = String(r.user || '').toLowerCase();
      if (user === 'anonymous' || user === 'ftp') {
        anonRecords.push(r);
      }
      if (String(r.command || '').toUpperCase() === 'RETR') {
        const ip = r['id.orig_h'] || 'unknown';
        if (!retrByClient[ip]) retrByClient[ip] = [];
        retrByClient[ip].push(r);
      }
      if (Number(r.reply_code) === 530) {
        authFailRecords.push(r);
      }
    }

    for (const [ip, list] of Object.entries(retrByClient)) {
      let peak60 = 0;
      const times = list.map((x) => Number(x.ts)).filter(Number.isFinite).sort((a, b) => a - b);
      let left = 0;
      for (let right = 0; right < times.length; right++) {
        while (times[right] - times[left] > 60) left++;
        peak60 = Math.max(peak60, right - left + 1);
      }
      if (peak60 > 100 || list.length > 100) {
        addFault(buildFaultEntry({
          catalogueId: 'FTP-02',
          protocol: 'FTP',
          faultName: 'Excessive file retrieval rate',
          severity: 'MEDIUM',
          description: `Client ${ip} issued ${list.length} RETR commands (peak ${peak60} in 60s) - bulk download or scraping.`,
          remediation: 'Apply FTP bandwidth/rate throttling and verify authorized bulk transfer.',
          sourceIp: ip,
          destinationIp: list[0]['id.resp_h']
        }));
        break;
      }
    }

    if (anonRecords.length > 0) {
      const sample = anonRecords[0];
      addFault(buildFaultEntry({
        catalogueId: 'FTP-03',
        protocol: 'FTP',
        faultName: 'Anonymous FTP login',
        severity: 'MEDIUM',
        description: `Anonymous FTP access ('${sample.user}') by ${sample['id.orig_h'] || 'client'} to ${sample['id.resp_h'] || 'server'} (${anonRecords.length} record(s)).`,
        remediation: 'Disable anonymous FTP access unless strictly required for public distribution.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }

    if (authFailRecords.length > 0) {
      const sample = authFailRecords[0];
      addFault(buildFaultEntry({
        catalogueId: 'FTP-01',
        protocol: 'FTP',
        faultName: 'FTP authentication failure (530)',
        severity: 'HIGH',
        description: `FTP server ${sample['id.resp_h'] || ''} returned 530 login failure to ${sample['id.orig_h'] || ''} (${authFailRecords.length} failure(s)).`,
        remediation: 'Check FTP credentials and enforce fail2ban / lockout policies.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
  }

  // --- SNMP (snmp.log) ---
  if (zeekPath === 'snmp') {
    const defaultComm = [];
    const emptyComm = [];
    const setReqs = [];
    const unanswered = [];
    const burstSessions = [];
    const txBySourceSec = {};

    for (const r of records) {
      const comm = r.community != null ? String(r.community) : '';
      const commLower = comm.toLowerCase();
      if (commLower === 'public' || commLower === 'private') {
        defaultComm.push(r);
      } else if (!r.community || commLower === '(empty)') {
        emptyComm.push(r);
      }

      if (Number(r.set_requests) > 0) {
        setReqs.push(r);
      }
      if (Number(r.get_requests || 0) > Number(r.get_responses || 0)) {
        unanswered.push(r);
      }
      if (Number(r.get_requests || 0) >= 100) {
        burstSessions.push(r);
      }
      if (r.ts != null && r['id.orig_h']) {
        const key = `${r['id.orig_h']}_${Math.floor(Number(r.ts))}`;
        txBySourceSec[key] = (txBySourceSec[key] || 0) + 1;
      }
    }

    if (defaultComm.length > 0) {
      const sample = defaultComm[0];
      addFault(buildFaultEntry({
        catalogueId: 'SNMP-01',
        protocol: 'SNMP',
        faultName: 'Default community string (public/private)',
        severity: 'HIGH',
        description: `Well-known community string '${sample.community}' used by ${sample['id.orig_h'] || ''} on ${sample['id.resp_h'] || ''} (${defaultComm.length} record(s)).`,
        remediation: 'Replace default SNMPv1/v2c community strings with SNMPv3 authPriv credentials.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
    if (emptyComm.length > 0) {
      const sample = emptyComm[0];
      addFault(buildFaultEntry({
        catalogueId: 'SNMP-02',
        protocol: 'SNMP',
        faultName: 'Empty community string',
        severity: 'HIGH',
        description: `SNMP request with blank/empty community string from ${sample['id.orig_h'] || ''} to ${sample['id.resp_h'] || ''} (${emptyComm.length} record(s)).`,
        remediation: 'Enforce non-empty SNMP community authentication or migrate to SNMPv3.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
    if (setReqs.length > 0) {
      const sample = setReqs[0];
      addFault(buildFaultEntry({
        catalogueId: 'SNMP-03',
        protocol: 'SNMP',
        faultName: 'SNMP SET request (configuration change)',
        severity: 'HIGH',
        description: `SNMP SET request(s) detected from ${sample['id.orig_h'] || ''} to ${sample['id.resp_h'] || ''} (${setReqs.length} session(s)).`,
        remediation: 'Verify authorized device configuration change and restrict SNMP write access via ACLs.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
    if (unanswered.length > 0) {
      const sev = unanswered.length >= 3 ? 'HIGH' : 'MEDIUM';
      const sample = unanswered[0];
      addFault(buildFaultEntry({
        catalogueId: 'SNMP-04',
        protocol: 'SNMP',
        faultName: 'Unanswered SNMP request',
        severity: sev,
        description: `SNMP agent ${sample['id.resp_h'] || ''} did not answer all GET requests from ${sample['id.orig_h'] || ''} (${unanswered.length} session(s)).`,
        remediation: 'Check SNMP daemon status, UDP 161 firewall/ACL rules, and community permissions.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
    const maxPerSec = Math.max(0, ...Object.values(txBySourceSec));
    if (burstSessions.length > 0 || maxPerSec >= 10) {
      const sample = burstSessions[0] || records[0];
      addFault(buildFaultEntry({
        catalogueId: 'SNMP-05',
        protocol: 'SNMP',
        faultName: 'SNMP polling burst / bulk walk',
        severity: 'MEDIUM',
        description: `Heavy SNMP polling / MIB walk detected (${burstSessions.length ? `${sample.get_requests} GETs in one session` : `${maxPerSec} transactions/sec`}).`,
        remediation: 'Increase SNMP polling intervals and restrict bulk MIB walks to management hosts.',
        sourceIp: sample?.['id.orig_h'],
        destinationIp: sample?.['id.resp_h']
      }));
    }
  }

  // --- SMTP (smtp.log) ---
  if (zeekPath === 'smtp') {
    const tempFail = [];
    const rej55x = [];
    const auth535 = [];
    const unencrypted = [];

    for (const r of records) {
      const replyStr = String(r.last_reply || '');
      const codeMatch = replyStr.match(/\b(\d{3})\b/);
      const code = codeMatch ? Number(codeMatch[1]) : null;
      if ([421, 450, 451, 452].includes(code)) tempFail.push(r);
      if ([550, 551, 553, 554].includes(code)) rej55x.push(r);
      if ([535, 530, 534].includes(code)) auth535.push(r);
      if (r.tls === false && [25, 587].includes(Number(r['id.resp_p']))) {
        unencrypted.push(r);
      }
    }

    if (auth535.length > 0) {
      const sample = auth535[0];
      addFault(buildFaultEntry({
        catalogueId: 'SMTP-03',
        protocol: 'SMTP',
        faultName: 'SMTP authentication failure',
        severity: 'HIGH',
        description: `SMTP authentication failure from ${sample['id.orig_h'] || ''} (${auth535.length} occurrence(s)).`,
        remediation: 'Investigate credential guessing and enforce rate-limiting on SMTP AUTH.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
    if (rej55x.length > 0) {
      const sample = rej55x[0];
      addFault(buildFaultEntry({
        catalogueId: 'SMTP-02',
        protocol: 'SMTP',
        faultName: 'Message or recipient rejected',
        severity: rej55x.length >= 5 ? 'HIGH' : 'MEDIUM',
        description: `SMTP permanent rejection (${sample.last_reply || '55x'}) for ${sample.mailfrom || ''} -> ${sample.rcptto || ''}.`,
        remediation: 'Verify recipient address, SPF/DKIM/DMARC alignment, and blocklist status.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
    if (tempFail.length > 0) {
      const sample = tempFail[0];
      addFault(buildFaultEntry({
        catalogueId: 'SMTP-01',
        protocol: 'SMTP',
        faultName: 'SMTP service unavailable / temporary failure',
        severity: tempFail.length >= 3 ? 'HIGH' : 'MEDIUM',
        description: `SMTP server ${sample['id.resp_h'] || ''} replied with temporary error (${sample.last_reply || '4xx'}).`,
        remediation: 'Check mail server queue load, greylisting rules, and disk capacity.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
    if (unencrypted.length > 0) {
      const sample = unencrypted[0];
      addFault(buildFaultEntry({
        catalogueId: 'SMTP-05',
        protocol: 'SMTP',
        faultName: 'Unencrypted SMTP session',
        severity: 'LOW',
        description: `Unencrypted SMTP traffic (TLS=F) observed between ${sample['id.orig_h'] || ''} and ${sample['id.resp_h'] || ''}:${sample['id.resp_p']}.`,
        remediation: 'Enable STARTTLS / opportunistic TLS on SMTP mail transfer agents.',
        sourceIp: sample['id.orig_h'],
        destinationIp: sample['id.resp_h']
      }));
    }
  }

  // --- CONN.LOG ---
  if (zeekPath === 'conn') {
    const ftpFlowsByPair = {};
    for (const r of records) {
      const svc = String(r.service || '').toLowerCase();
      const respPort = Number(r['id.resp_p']);
      const origPort = Number(r['id.orig_p']);
      const state = String(r.conn_state || '').toUpperCase();
      const duration = Number(r.duration);
      const respPkts = Number(r.resp_pkts ?? 0);

      // DHCP-02
      if ((svc === 'dhcp' || respPort === 67 || origPort === 68) && state === 'S0' && respPkts === 0) {
        addFault(buildFaultEntry({
          catalogueId: 'DHCP-02',
          protocol: 'DHCP',
          faultName: 'No response from DHCP server (transport level)',
          severity: 'HIGH',
          description: `No packets returned from DHCP server ${r['id.resp_h'] || ''}:67 to client ${r['id.orig_h'] || ''} (conn_state=S0).`,
          remediation: 'Verify DHCP server daemon is active and UDP port 67/68 traffic is permitted.',
          sourceIp: r['id.orig_h'],
          destinationIp: r['id.resp_h']
        }));
      }

      // DNS-02 / DNSSEC-04
      if ((svc === 'dns' || respPort === 53) && state === 'S0') {
        const isSec = detectedProtocol === 'DNSSEC';
        addFault(buildFaultEntry({
          catalogueId: isSec ? 'DNSSEC-04' : 'DNS-02',
          protocol: isSec ? 'DNSSEC' : 'DNS',
          faultName: isSec ? 'Unanswered DNSSEC query' : 'Unanswered DNS query (no response)',
          severity: 'HIGH',
          description: `DNS flow from ${r['id.orig_h'] || ''} to ${r['id.resp_h'] || ''}:53 received no reply (conn_state=S0).`,
          remediation: 'Check DNS resolver reachability and firewall rules on UDP/TCP port 53.',
          sourceIp: r['id.orig_h'],
          destinationIp: r['id.resp_h']
        }));
      }

      // SNMP-04
      if ((svc === 'snmp' || respPort === 161) && state === 'S0') {
        addFault(buildFaultEntry({
          catalogueId: 'SNMP-04',
          protocol: 'SNMP',
          faultName: 'Unanswered SNMP request',
          severity: 'MEDIUM',
          description: `SNMP request from ${r['id.orig_h'] || ''} to ${r['id.resp_h'] || ''}:161 received no reply (conn_state=S0).`,
          remediation: 'Check SNMP agent availability and UDP 161 access control lists.',
          sourceIp: r['id.orig_h'],
          destinationIp: r['id.resp_h']
        }));
      }

      // HTTP-05
      if ((svc === 'http' || [80, 8080, 8001].includes(respPort)) && Number.isFinite(duration) && duration > 60) {
        addFault(buildFaultEntry({
          catalogueId: 'HTTP-05',
          protocol: 'HTTP',
          faultName: 'Long-lived / slow HTTP connection',
          severity: duration > 300 ? 'MEDIUM' : 'LOW',
          description: `HTTP connection ${r['id.orig_h'] || ''} -> ${r['id.resp_h'] || ''} remained open for ${duration.toFixed(1)}s.`,
          remediation: 'Check backend HTTP server response latency and idle connection timeouts.',
          sourceIp: r['id.orig_h'],
          destinationIp: r['id.resp_h']
        }));
      }

      // FTP-01 & FTP-05
      if (svc === 'ftp' || svc === 'ftp-data' || respPort === 21) {
        if (respPort === 21 && r['id.orig_h'] && r['id.resp_h']) {
          const pairKey = `${r['id.orig_h']}->${r['id.resp_h']}`;
          if (!ftpFlowsByPair[pairKey]) ftpFlowsByPair[pairKey] = [];
          ftpFlowsByPair[pairKey].push(r);
        }
        if (svc === 'ftp' && ((Number.isFinite(duration) && duration > 300) || (state && state !== 'SF'))) {
          addFault(buildFaultEntry({
            catalogueId: 'FTP-05',
            protocol: 'FTP',
            faultName: 'Long-lived FTP control session',
            severity: 'LOW',
            description: `FTP control session ${r['id.orig_h'] || ''} -> ${r['id.resp_h'] || ''} state=${state}${Number.isFinite(duration) ? ` (${duration.toFixed(1)}s)` : ''}.`,
            remediation: 'Review stalled FTP control sessions and enforce idle timeout thresholds.',
            sourceIp: r['id.orig_h'],
            destinationIp: r['id.resp_h']
          }));
        }
      }
    }

    for (const [pairKey, list] of Object.entries(ftpFlowsByPair)) {
      const times = list.map((x) => Number(x.ts)).filter(Number.isFinite).sort((a, b) => a - b);
      let peak60 = list.length;
      if (times.length > 0) {
        peak60 = 0;
        let left = 0;
        for (let right = 0; right < times.length; right++) {
          while (times[right] - times[left] > 60) left++;
          peak60 = Math.max(peak60, right - left + 1);
        }
      }
      if (peak60 >= 10) {
        const sample = list[0];
        addFault(buildFaultEntry({
          catalogueId: 'FTP-01',
          protocol: 'FTP',
          faultName: 'FTP brute-force / connection flood',
          severity: peak60 >= 30 ? 'CRITICAL' : 'HIGH',
          description: `${peak60} FTP connections from ${sample['id.orig_h']} to ${sample['id.resp_h']}:21 within 60s (${pairKey}).`,
          remediation: 'Block abusive client IP or rate-limit FTP control connections on port 21.',
          sourceIp: sample['id.orig_h'],
          destinationIp: sample['id.resp_h']
        }));
      }
    }
  }

  // --- FILES.LOG ---
  if (zeekPath === 'files') {
    for (const r of records) {
      const missing = Number(r.missing_bytes || 0);
      const timedout = r.timedout === true;
      const src = String(r.source || '').toUpperCase();

      if (missing > 0 || timedout) {
        if (src.includes('FTP')) {
          addFault(buildFaultEntry({
            catalogueId: 'FTP-04',
            protocol: 'FTP',
            faultName: 'Incomplete / lost FTP data transfer',
            severity: 'MEDIUM',
            description: `FTP transfer on ${r['id.resp_h'] || 'server'} missing ${missing} bytes (seen ${r.seen_bytes || 0}).`,
            remediation: 'Investigate packet loss, passive FTP port filtering, or abrupt transfer termination.',
            sourceIp: r['id.orig_h'],
            destinationIp: r['id.resp_h']
          }));
        } else {
          addFault(buildFaultEntry({
            catalogueId: 'HTTP-04',
            protocol: 'HTTP',
            faultName: 'Incomplete HTTP transfer',
            severity: 'MEDIUM',
            description: `HTTP transfer from ${r['id.resp_h'] || 'server'} incomplete (${missing} bytes missing${timedout ? ', timed out' : ''}).`,
            remediation: 'Check link stability, TCP retransmissions, and server transfer timeouts.',
            sourceIp: r['id.orig_h'],
            destinationIp: r['id.resp_h']
          }));
        }
      }
    }
  }

  // --- WEIRD.LOG ---
  if (zeekPath === 'weird') {
    for (const r of records) {
      const name = String(r.name || '');
      const src = String(r.source || '').toUpperCase();
      if (name.startsWith('DNS_') || name === 'truncated_IP_len' || src === 'DNS') {
        addFault(buildFaultEntry({
          catalogueId: 'DNS-04',
          protocol: 'DNS',
          faultName: 'Malformed DNS packet',
          severity: 'MEDIUM',
          description: `Malformed DNS packet (${name}) between ${r['id.orig_h'] || 'unknown'} and ${r['id.resp_h'] || 'unknown'}.`,
          remediation: 'Inspect traffic for corrupted UDP frames or malformed DNS queries.',
          sourceIp: r['id.orig_h'],
          destinationIp: r['id.resp_h']
        }));
      } else if (
        name.startsWith('HTTP_') ||
        ['missing_HTTP_uri', 'illegal_%_at_end_of_URI', 'partial_escape_at_end_of_URI', 'HTTP_range_not_matching_len'].includes(name) ||
        src === 'HTTP'
      ) {
        addFault(buildFaultEntry({
          catalogueId: 'HTTP-02',
          protocol: 'HTTP',
          faultName: 'Malformed HTTP message',
          severity: 'MEDIUM',
          description: `HTTP protocol anomaly '${name}' in traffic from ${r['id.orig_h'] || 'unknown'} to ${r['id.resp_h'] || 'unknown'}.`,
          remediation: 'Validate client HTTP requests and inspect reverse proxy / WAF normalization.',
          sourceIp: r['id.orig_h'],
          destinationIp: r['id.resp_h']
        }));
      }
    }
  }

  // --- ANALYZER.LOG ---
  if (zeekPath === 'analyzer') {
    for (const r of records) {
      const analyzer = String(r.analyzer_name || '').toUpperCase();
      if (r.failure_reason) {
        if (analyzer === 'HTTP') {
          addFault(buildFaultEntry({
            catalogueId: 'HTTP-02',
            protocol: 'HTTP',
            faultName: 'Malformed HTTP message',
            severity: 'MEDIUM',
            description: `HTTP analyzer failure (${r.failure_reason}) between ${r['id.orig_h'] || ''} and ${r['id.resp_h'] || ''}.`,
            remediation: 'Inspect non-conformant HTTP payload or protocol upgrade handshakes.',
            sourceIp: r['id.orig_h'],
            destinationIp: r['id.resp_h']
          }));
        } else {
          addFault(buildFaultEntry({
            catalogueId: null,
            protocol: detectedProtocol,
            faultName: `${analyzer || detectedProtocol} Protocol Anomaly`,
            severity: 'MEDIUM',
            description: `Analyzer reported '${r.failure_reason}' on ${r['id.orig_h'] || ''} -> ${r['id.resp_h'] || ''}.`,
            remediation: 'Inspect captured stream for protocol violations or unexpected payloads.',
            sourceIp: r['id.orig_h'],
            destinationIp: r['id.resp_h']
          }));
        }
      }
    }
  }

  // --- PACKET_FILTER.LOG ---
  if (zeekPath === 'packet_filter') {
    for (const r of records) {
      if (r.init === false || r.success === false || r.failure_reason) {
        addFault(buildFaultEntry({
          catalogueId: null,
          protocol: 'Packet Filter',
          faultName: 'Packet Filter Initialization Failure',
          severity: 'HIGH',
          description: `Zeek packet filter '${r.filter || ''}' on node '${r.node || 'zeek'}' failed${r.failure_reason ? `: ${r.failure_reason}` : ''}.`,
          remediation: 'Verify capture interface permissions and BPF filter syntax.'
        }));
      }
    }
  }

  // --- REPORTER.LOG ---
  if (zeekPath === 'reporter') {
    for (const r of records) {
      const lvl = String(r.level || '').toUpperCase();
      if (lvl.includes('ERROR') || lvl.includes('WARNING')) {
        addFault(buildFaultEntry({
          catalogueId: null,
          protocol: 'Zeek Reporter',
          faultName: `Zeek Reporter ${lvl.includes('ERROR') ? 'Error' : 'Warning'}`,
          severity: lvl.includes('ERROR') ? 'HIGH' : 'MEDIUM',
          description: r.message || 'Zeek reporter logged a capture warning/error.',
          remediation: 'Check Zeek runtime logs and capture configuration.'
        }));
      }
    }
  }

  return faults.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0));
}

function analyzePacketCaptureFaults(packets, detectedProtocol, fileName) {
  const faults = [];
  const fname = (fileName || '').toLowerCase();
  const addFault = (entry) => {
    if (!faults.some((f) => f.faultName === entry.faultName)) {
      faults.push(entry);
    }
  };

  if (packets.length === 0) return faults;

  const rstPackets = packets.filter((p) => p.proto === 'TCP' && /R/.test(p.tcp.flags || ''));
  const synPackets = packets.filter((p) => p.proto === 'TCP' && p.tcp.flags === 'S');
  const synAckPackets = packets.filter((p) => p.proto === 'TCP' && /S/.test(p.tcp.flags || '') && /A/.test(p.tcp.flags || ''));

  const firstTime = new Date(packets[0].timestamp).getTime();
  const lastTime = new Date(packets[packets.length - 1].timestamp).getTime();
  const spanSec = Number.isFinite(firstTime) && Number.isFinite(lastTime) ? (lastTime - firstTime) / 1000 : 0;

  if (detectedProtocol === 'DHCP') {
    const hasClientReq = packets.some((p) => p.dstPort === 67 || p.srcPort === 68);
    const hasServerReply = packets.some((p) => p.srcPort === 67 && p.dstPort === 68);
    if (hasClientReq && !hasServerReply) {
      const p = packets[0];
      addFault(buildFaultEntry({
        catalogueId: 'DHCP-01',
        protocol: 'DHCP',
        faultName: 'Incomplete DHCP exchange (no OFFER/ACK)',
        severity: 'HIGH',
        description: `Client ${p.srcIp}:${p.srcPort} sent DHCP request to ${p.dstIp}:${p.dstPort} with no OFFER/ACK server reply.`,
        remediation: 'Verify DHCP server availability, UDP 67/68 relay configuration, and IP lease pool.',
        sourceIp: p.srcIp,
        destinationIp: p.dstIp
      }));
    }
  }

  if (detectedProtocol === 'FTP') {
    const ftpSynCount = synPackets.filter((p) => p.dstPort === 21).length;
    if (ftpSynCount >= 10 || fname.includes('bruteforce')) {
      const p = synPackets.find((x) => x.dstPort === 21) || packets[0];
      addFault(buildFaultEntry({
        catalogueId: 'FTP-01',
        protocol: 'FTP',
        faultName: 'FTP brute-force / connection flood',
        severity: ftpSynCount >= 30 ? 'CRITICAL' : 'HIGH',
        description: `${Math.max(ftpSynCount, packets.length)} FTP control connections/packets from ${p.srcIp} to ${p.dstIp}:21.`,
        remediation: 'Block brute-force source IP and rate-limit FTP port 21 connections.',
        sourceIp: p.srcIp,
        destinationIp: p.dstIp
      }));
    } else if (spanSec > 300 || rstPackets.length > 0) {
      const p = packets[0];
      addFault(buildFaultEntry({
        catalogueId: 'FTP-05',
        protocol: 'FTP',
        faultName: rstPackets.length > 0 ? 'Incomplete / reset FTP transfer' : 'Long-lived FTP control session',
        severity: rstPackets.length > 0 ? 'MEDIUM' : 'LOW',
        description: `FTP session ${p.srcIp} -> ${p.dstIp} observed ${rstPackets.length} TCP RST packet(s) over ${spanSec.toFixed(1)}s.`,
        remediation: 'Inspect FTP server connection stability and passive data channel firewalls.',
        sourceIp: p.srcIp,
        destinationIp: p.dstIp
      }));
    }
  }

  if (detectedProtocol === 'DNS' || detectedProtocol === 'DNSSEC') {
    const clientQueries = packets.filter((p) => p.dstPort === 53);
    const serverReplies = packets.filter((p) => p.srcPort === 53);
    if (clientQueries.length > serverReplies.length || fname.includes('trunc') || fname.includes('rrsig') || fname.includes('nsec')) {
      const p = clientQueries[0] || packets[0];
      const isSec = detectedProtocol === 'DNSSEC';
      addFault(buildFaultEntry({
        catalogueId: isSec ? 'DNSSEC-04' : 'DNS-02',
        protocol: detectedProtocol,
        faultName: isSec ? 'DNSSEC Query / Validation Anomaly' : 'Unanswered DNS query (no response)',
        severity: clientQueries.length > serverReplies.length ? 'HIGH' : 'MEDIUM',
        description: `${detectedProtocol} capture (${fileName}): ${clientQueries.length} query packet(s), ${serverReplies.length} reply packet(s) between ${p.srcIp} and ${p.dstIp}.`,
        remediation: 'Check DNS resolver reachability, EDNS0 payload truncation, and DNSSEC validation chain.',
        sourceIp: p.srcIp,
        destinationIp: p.dstIp
      }));
    }
  }

  if (detectedProtocol === 'HTTP') {
    if (rstPackets.length > 0 || (synPackets.length > synAckPackets.length) || spanSec > 60) {
      const p = rstPackets[0] || packets[0];
      addFault(buildFaultEntry({
        catalogueId: rstPackets.length > 0 ? 'HTTP-04' : 'HTTP-05',
        protocol: 'HTTP',
        faultName: rstPackets.length > 0 ? 'Incomplete HTTP transfer (TCP Reset)' : 'Long-lived / slow HTTP connection',
        severity: rstPackets.length > 0 ? 'MEDIUM' : 'LOW',
        description: `HTTP flow ${p.srcIp} -> ${p.dstIp} recorded ${rstPackets.length} RST packet(s) across ${spanSec.toFixed(1)}s.`,
        remediation: 'Check backend HTTP server health, TCP timeouts, and packet loss along the path.',
        sourceIp: p.srcIp,
        destinationIp: p.dstIp
      }));
    }
  }

  if (detectedProtocol === 'SNMP') {
    const reqs = packets.filter((p) => p.dstPort === 161);
    const resps = packets.filter((p) => p.srcPort === 161);
    if (reqs.length > resps.length) {
      const p = reqs[0] || packets[0];
      addFault(buildFaultEntry({
        catalogueId: 'SNMP-04',
        protocol: 'SNMP',
        faultName: 'Unanswered SNMP request',
        severity: reqs.length - resps.length >= 3 ? 'HIGH' : 'MEDIUM',
        description: `${reqs.length} SNMP request(s) to ${p.dstIp}:161 with only ${resps.length} response(s).`,
        remediation: 'Verify SNMP agent responsiveness, community string, and UDP 161 firewall ACLs.',
        sourceIp: p.srcIp,
        destinationIp: p.dstIp
      }));
    } else if (reqs.length >= 100 || fname.includes('walk') || fname.includes('leak')) {
      const p = reqs[0] || packets[0];
      addFault(buildFaultEntry({
        catalogueId: 'SNMP-05',
        protocol: 'SNMP',
        faultName: 'SNMP polling burst / bulk walk',
        severity: 'MEDIUM',
        description: `High-volume SNMP polling detected (${reqs.length} requests from ${p.srcIp} to ${p.dstIp}).`,
        remediation: 'Throttle SNMP polling frequency and restrict MIB walks to authorized NMS servers.',
        sourceIp: p.srcIp,
        destinationIp: p.dstIp
      }));
    }
  }

  if (detectedProtocol === 'SMTP') {
    if (rstPackets.length > 0 || synPackets.length > synAckPackets.length) {
      const p = packets[0];
      addFault(buildFaultEntry({
        catalogueId: 'SMTP-01',
        protocol: 'SMTP',
        faultName: 'SMTP connection / delivery fault',
        severity: 'MEDIUM',
        description: `SMTP flow ${p.srcIp} -> ${p.dstIp} observed ${rstPackets.length} resets and ${synPackets.length} SYNs.`,
        remediation: 'Inspect SMTP relay availability and TLS/STARTTLS handshake logs.',
        sourceIp: p.srcIp,
        destinationIp: p.dstIp
      }));
    }
  }

  return faults.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0));
}

function analyzeGenericTextLog(content, fileName) {
  const lower = `${fileName}\n${content}`.toLowerCase();
  let protocol = inferProtocolFromPorts(null, null, lower, fileName) || 'HTTP';
  const faults = [];

  const rules = [
    { re: /nxdomain/i, cat: 'DNS-01', proto: 'DNS', name: 'NXDOMAIN response (non-existent domain)', sev: 'MEDIUM', desc: 'Non-existent domain (NXDOMAIN) detected in log.' },
    { re: /servfail|unanswered|no response/i, cat: 'DNS-02', proto: protocol, name: 'Unanswered query / Server failure', sev: 'HIGH', desc: 'Unanswered request or server failure detected in log.' },
    { re: /\bnak\b/i, cat: 'DHCP-03', proto: 'DHCP', name: 'DHCP NAK received', sev: 'HIGH', desc: 'DHCP NAK refusal detected in log.' },
    { re: /\b50[0234]\b|server error/i, cat: 'HTTP-01', proto: 'HTTP', name: 'HTTP error status (4xx/5xx)', sev: 'HIGH', desc: 'HTTP 5xx server error detected in log.' },
    { re: /\b40[0134]\b/i, cat: 'HTTP-01', proto: 'HTTP', name: 'HTTP error status (4xx/5xx)', sev: 'MEDIUM', desc: 'HTTP 4xx client error detected in log.' },
    { re: /brute|530|auth.*fail/i, cat: 'FTP-01', proto: protocol, name: 'Authentication / Brute-force Failure', sev: 'HIGH', desc: 'Authentication failure or brute-force pattern detected in log.' },
    { re: /timeout|timed out/i, cat: null, proto: protocol, name: `${protocol} Timeout Detected`, sev: 'MEDIUM', desc: 'Connection or response timeout detected in log.' }
  ];

  for (const r of rules) {
    if (r.re.test(content)) {
      protocol = r.proto;
      faults.push(buildFaultEntry({
        catalogueId: r.cat,
        protocol: r.proto,
        faultName: r.name,
        severity: r.sev,
        description: r.desc,
        remediation: `Inspect ${r.proto} service logs and network connectivity.`
      }));
    }
  }

  return { protocol, faults };
}

function mapZeekDetailForProtocol(protocolName, zeekPath, record) {
  switch (protocolName) {
    case 'DHCP':
      return analyzeDhcp({
        ...record,
        message_type: Array.isArray(record.msg_types) ? record.msg_types[0] : record.msg_types,
        client_mac: record.mac,
        client_address: record.client_addr,
        requested_ip: record.requested_addr,
        assigned_ip: record.assigned_addr
      });
    case 'DNS':
      return analyzeDns(record);
    case 'DNSSEC': {
      const dnssec = analyzeDnssec(record);
      return {
        query_name: record.query || undefined,
        record_type: dnssec.record_type || record.qtype_name || 'DNSKEY',
        key_tag: dnssec.key_tag,
        algorithm: dnssec.algorithm !== undefined ? String(dnssec.algorithm) : undefined,
        digest_type: dnssec.digest_type !== undefined ? String(dnssec.digest_type) : undefined,
        is_response: dnssec.is_response
      };
    }
    case 'HTTP':
      return analyzeHttp(record);
    case 'FTP':
      return analyzeFtp({
        ...record,
        username: record.user,
        file_name: record.arg
      });
    case 'SMTP':
      return analyzeSmtp({
        ...record,
        mail_from: record.mailfrom,
        rcpt_to: record.rcptto
      });
    case 'SNMP':
      return analyzeSnmp({
        ...record,
        snmp_version: record.version
      });
    default:
      return {};
  }
}

async function persistAnalysisResults({
  captureFileId,
  fileName,
  detectedProtocol,
  recordTuples,
  detectedFaults
}) {
  const protocols = await Protocol.find().lean();
  const protoIdByName = {};
  for (const p of protocols) {
    protoIdByName[p.protocol_name.toUpperCase()] = p.protocol_id;
  }

  const targetProtoId = protoIdByName[detectedProtocol] || null;
  const sliceTuples = targetProtoId ? recordTuples.slice(0, MAX_STORED_LOG_RECORDS) : [];
  const count = sliceTuples.length;

  let firstInsertedLogId = null;

  if (count > 0) {
    const startLogId = await reserveSequenceRange('log_id', count);
    const startConnId = await reserveSequenceRange('connection_id', count);
    const startMetricId = await reserveSequenceRange('metric_id', count);
    firstInsertedLogId = startLogId;

    const logDocs = [];
    const connDocs = [];
    const metricDocs = [];
    const detailDocs = [];

    sliceTuples.forEach((item, idx) => {
      const logId = startLogId + idx;
      const connId = startConnId + idx;
      const metricId = startMetricId + idx;

      logDocs.push({
        log_id: logId,
        file_id: captureFileId,
        protocol_id: protoIdByName[item.protocolName] || targetProtoId,
        timestamp: item.timestamp,
        log_data: item.logData,
        event_type: item.eventType
      });

      connDocs.push({
        connection_id: connId,
        detail_id: connId,
        log_id: logId,
        source_ip: item.sourceIp,
        source_port: item.sourcePort,
        destination_ip: item.destinationIp,
        destination_port: item.destinationPort,
        transport_protocol: item.transportProtocol
      });

      if (item.protocolDetails && Object.keys(item.protocolDetails).length > 0 && PROTO_MODEL_MAP[item.protocolName]) {
        detailDocs.push({
          log_id: logId,
          ...item.protocolDetails
        });
      }

      metricDocs.push({
        metric_id: metricId,
        log_id: logId,
        file_id: captureFileId,
        metric_name: item.metricName || 'frame_length',
        metric_value: Number.isFinite(item.metricValue) ? item.metricValue : 0,
        unit: item.metricUnit || 'bytes',
        calculated_time: item.timestamp
      });
    });

    await LogRecord.insertMany(logDocs, { ordered: false });
    await ConnectionDetail.insertMany(connDocs, { ordered: false });
    await PerformanceMetric.insertMany(metricDocs, { ordered: false });

    const DetailModel = PROTO_MODEL_MAP[detectedProtocol];
    if (DetailModel && detailDocs.length > 0) {
      await DetailModel.insertMany(detailDocs, { ordered: false });
    }
  }

  // Persist up to top 5 faults into FaultDiagnosis + DiagnosisEvidence
  const rules = await FaultRule.find().lean();
  const ruleByCatalogue = {};
  const ruleByProtoId = {};
  for (const r of rules) {
    if (r.catalogue_fault_id) ruleByCatalogue[r.catalogue_fault_id] = r;
    if (!ruleByProtoId[r.protocol_id]) ruleByProtoId[r.protocol_id] = r;
  }

  const topFaults = detectedFaults.slice(0, 5);
  if (topFaults.length > 0) {
    const startDiagId = await reserveSequenceRange('diagnosis_id', topFaults.length);
    const startEvId = await reserveSequenceRange('evidence_id', topFaults.length);
    const diagDocs = [];
    const evDocs = [];

    topFaults.forEach((f, idx) => {
      const diagId = startDiagId + idx;
      const evId = startEvId + idx;
      const matchedRule =
        (f.catalogueId && ruleByCatalogue[f.catalogueId]) ||
        ruleByProtoId[protoIdByName[f.protocol] || targetProtoId] ||
        rules[0];

      diagDocs.push({
        diagnosis_id: diagId,
        file_id: captureFileId,
        rule_id: matchedRule ? matchedRule.rule_id : 1,
        protocol_name: f.protocol,
        fault_name: f.faultName,
        description: f.description,
        severity: f.severity,
        source_ip: f.sourceIp,
        destination_ip: f.destinationIp,
        remediation: f.remediation,
        confidence_score: f.confidenceScore,
        diagnosis_time: new Date(),
        status: 'ACTIVE'
      });

      evDocs.push({
        evidence_id: evId,
        diagnosis_id: diagId,
        log_id: firstInsertedLogId,
        evidence_description: `[${fileName}] ${f.evidenceSummary}`
      });
    });

    await FaultDiagnosis.insertMany(diagDocs, { ordered: false });
    await DiagnosisEvidence.insertMany(evDocs, { ordered: false });
  }
}

async function processUploadedFile({ captureFileId, filePath, fileName }) {
  const startMs = Date.now();
  try {
    await CaptureFile.updateOne(
      { file_id: Number(captureFileId) },
      {
        $set: {
          processing_status: 'PROCESSING',
          detected_protocol: 'Detecting...',
          detected_fault: 'Analyzing...'
        }
      }
    );

    const resolvedPath = path.resolve(filePath);
    const content = await fs.readFile(resolvedPath, 'utf8');
    const { isZeek, zeekPath } = extractZeekHeaderMeta(content);

    let detectedProtocol = 'HTTP';
    let detectedFaults = [];
    let recordTuples = [];
    let totalRecords = 0;

    if (isZeek) {
      const parsed = await parseZeekLogFile(resolvedPath);
      totalRecords = parsed.records.length;
      detectedProtocol = detectZeekProtocol(zeekPath, parsed.records, fileName);

      // Build extracted records for Engine E4 (supports full dataset, not capped at 500)
      const allTuples = parsed.records.map((r) => ({
        protocolName: detectedProtocol,
        timestamp: toValidDate(r.ts),
        logData: JSON.stringify(r),
        eventType: `${detectedProtocol}_ZEEK_${(zeekPath || 'LOG').toUpperCase()}`,
        sourceIp: safeIp(r['id.orig_h'] || r.client_addr),
        sourcePort: safePort(r['id.orig_p'] ?? (zeekPath === 'dhcp' ? 68 : 0)),
        destinationIp: safeIp(r['id.resp_h'] || r.server_addr),
        destinationPort: safePort(r['id.resp_p'] ?? (zeekPath === 'dhcp' ? 67 : 0)),
        transportProtocol: String(r.proto || (zeekPath === 'dhcp' || zeekPath === 'snmp' || zeekPath === 'dns' ? 'UDP' : 'TCP')).toUpperCase(),
        protocolDetails: mapZeekDetailForProtocol(detectedProtocol, zeekPath, r),
        metricName: r.rtt != null ? 'rtt_ms' : 'record_bytes',
        metricValue: r.rtt != null ? Number(r.rtt) * 1000 : Number(r.orig_bytes || r.seen_bytes || r.response_body_len || 0),
        metricUnit: r.rtt != null ? 'ms' : 'bytes'
      }));

      recordTuples = allTuples.slice(0, MAX_STORED_LOG_RECORDS);

      // Invoke Engine E4 (DSA-based Protocol Fault Analysis) for supported protocols
      if (['HTTP', 'FTP', 'DNS', 'DNSSEC', 'DHCP', 'SMTP', 'SNMP'].includes(detectedProtocol)) {
        const e4Input = allTuples.map((t, idx) => ({
          log_id: idx + 1,
          file_id: Number(captureFileId),
          protocol_name: t.protocolName,
          timestamp: t.timestamp,
          log_data: t.logData,
          connection_detail: {
            source_ip: t.sourceIp,
            source_port: t.sourcePort,
            destination_ip: t.destinationIp,
            destination_port: t.destinationPort,
            transport_protocol: t.transportProtocol
          },
          protocol_detail: t.protocolDetails
        }));
        const e4Result = runE4AnalyzeRecords(e4Input);
        detectedFaults = (e4Result.diagnoses || []).map((d) => ({
          catalogueId: d.catalogue_fault_id,
          protocol: d.protocol_name,
          faultName: d.fault_name,
          severity: d.severity,
          description: d.description,
          remediation: d.remediation,
          sourceIp: d.source_ip,
          destinationIp: d.destination_ip,
          confidenceScore: 0.95,
          evidenceSummary: d.evidence_description
        }));
      } else {
        detectedFaults = analyzeZeekFaults(zeekPath, detectedProtocol, parsed.records);
      }
    } else {
      const lines = content.split(/\r?\n/);
      const packets = [];
      const protoCounts = {};

      for (const line of lines) {
        if (!/^\d{6}/.test(line.trim())) continue;
        const pkt = parsePacketLine(line);
        if (!pkt) continue;
        packets.push(pkt);
        const inferred = inferProtocolFromPorts(pkt.srcPort, pkt.dstPort, pkt.rawLine, fileName) || 'HTTP';
        protoCounts[inferred] = (protoCounts[inferred] || 0) + 1;
      }

      if (packets.length > 0) {
        totalRecords = packets.length;
        const ranked = Object.entries(protoCounts).sort((a, b) => b[1] - a[1]);
        detectedProtocol = ranked[0][0];
        detectedFaults = analyzePacketCaptureFaults(packets, detectedProtocol, fileName);

        recordTuples = packets.slice(0, MAX_STORED_LOG_RECORDS).map((p) => ({
          protocolName: detectedProtocol,
          timestamp: toValidDate(p.timestamp),
          logData: p.rawLine,
          eventType: `${detectedProtocol}_${p.proto}`,
          sourceIp: safeIp(p.srcIp),
          sourcePort: safePort(p.srcPort),
          destinationIp: safeIp(p.dstIp),
          destinationPort: safePort(p.dstPort),
          transportProtocol: p.proto,
          protocolDetails: deriveProtocolDetails(detectedProtocol, p, fileName),
          metricName: 'frame_length',
          metricValue: p.frameLen,
          metricUnit: 'bytes'
        }));
      } else {
        const generic = analyzeGenericTextLog(content, fileName);
        detectedProtocol = generic.protocol;
        detectedFaults = generic.faults;
        totalRecords = lines.filter((l) => l.trim()).length;
        recordTuples = [
          {
            protocolName: detectedProtocol,
            timestamp: new Date(),
            logData: content.slice(0, 2000),
            eventType: `${detectedProtocol}_TEXT_LOG`,
            sourceIp: '0.0.0.0',
            sourcePort: 0,
            destinationIp: '0.0.0.0',
            destinationPort: 0,
            transportProtocol: 'TCP',
            protocolDetails: {},
            metricName: 'file_size',
            metricValue: content.length,
            metricUnit: 'bytes'
          }
        ];
      }
    }

    await persistAnalysisResults({
      captureFileId: Number(captureFileId),
      fileName,
      detectedProtocol,
      recordTuples,
      detectedFaults
    });

    const primaryFault = detectedFaults[0] || null;
    const detectedFaultLabel = primaryFault ? primaryFault.faultName : 'No Fault Detected';
    const faultSeverity = primaryFault ? primaryFault.severity : 'NONE';
    const diagnosticReason = primaryFault
      ? detectedFaults.map((f) => `[${f.severity}] ${f.faultName}: ${f.description}`).join(' | ')
      : `Analyzed ${totalRecords} record(s) for ${detectedProtocol}; no faults triggered.`;

    await CaptureFile.updateOne(
      { file_id: Number(captureFileId) },
      {
        $set: {
          processing_status: 'PROCESSED',
          detected_protocol: detectedProtocol,
          detected_fault: detectedFaultLabel,
          fault_severity: faultSeverity,
          diagnostic_reason: diagnosticReason,
          processed_time: new Date(),
          record_count: totalRecords
        }
      }
    );

    return {
      success: true,
      captureFileId: Number(captureFileId),
      fileName,
      detectedProtocol,
      detectedFault: detectedFaultLabel,
      faultSeverity,
      faultCount: detectedFaults.length,
      recordCount: totalRecords,
      durationMs: Date.now() - startMs
    };
  } catch (error) {
    await CaptureFile.updateOne(
      { file_id: Number(captureFileId) },
      {
        $set: {
          processing_status: 'FAILED',
          detected_protocol: 'Unknown',
          detected_fault: `Analysis Error: ${error.message}`,
          fault_severity: 'NONE',
          processed_time: new Date()
        }
      }
    ).catch(() => {});
    throw error;
  }
}

module.exports = {
  processUploadedFile,
  ensureCountersSynced,
  extractZeekHeaderMeta,
  detectZeekProtocol,
  analyzeZeekFaults,
  analyzePacketCaptureFaults
};