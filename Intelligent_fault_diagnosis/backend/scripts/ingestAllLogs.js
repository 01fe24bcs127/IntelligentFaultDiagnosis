/**
 * Full Log Ingestion & Seeding Script (Node.js)
 * Reads and parses ALL 45 converted log files across all 7 protocols
 * (DHCP, DNS, DNSSEC, FTP, HTTP, SMTP, SNMP) from data/logs/7protocols/
 * and stores 100% of the packet data into the appropriate database tables in MongoDB Compass.
 */
const fs = require('fs');
const path = require('path');
const { connectDatabase, closeConnection } = require('../config/database');
const {
  User,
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
const { parsePacketLine, deriveProtocolDetails } = require('./parseAndIngestLogs');
const { FaultDiagnosisService } = require('../services');

const PRIMARY_LOGS_DIR = path.resolve(__dirname, '../data/logs/7protocols');
const FALLBACK_LOGS_DIR = path.resolve(
  'C:/Users/Aishwarya Vaidyamath/.gemini/antigravity/brain/3963cc70-9768-4074-9136-24894850028e/scratch/logs/7protocols'
);
const LOGS_BASE_DIR = fs.existsSync(PRIMARY_LOGS_DIR) ? PRIMARY_LOGS_DIR : FALLBACK_LOGS_DIR;

const SUPPORTED_PROTOCOLS = [
  { protocol_id: 1, protocol_name: 'HTTP', description: 'Hypertext Transfer Protocol - Web application and REST communication' },
  { protocol_id: 2, protocol_name: 'FTP', description: 'File Transfer Protocol - File transmission and command session management' },
  { protocol_id: 3, protocol_name: 'DNS', description: 'Domain Name System - Hostname to IP address translation' },
  { protocol_id: 4, protocol_name: 'DNSSEC', description: 'Domain Name System Security Extensions - Authenticated DNS responses with cryptographic signatures' },
  { protocol_id: 5, protocol_name: 'DHCP', description: 'Dynamic Host Configuration Protocol - Dynamic IP address leasing and network parameter configuration' },
  { protocol_id: 6, protocol_name: 'SMTP', description: 'Simple Mail Transfer Protocol - Mail delivery and relay transmission' },
  { protocol_id: 7, protocol_name: 'SNMP', description: 'Simple Network Management Protocol - Network device health, MIB telemetry, and traps' }
];

const SAMPLE_FAULT_RULES = [
  {
    protocol: 'DNS',
    rule_name: 'DNS Resolution Failure (NXDOMAIN / SERVFAIL)',
    priority: 'HIGH',
    condition: "response_code IN ('NXDOMAIN', 'SERVFAIL') OR (is_response = true AND answer_count = 0)",
    description: 'Authoritative nameserver unreachable, domain configuration fault, or DNS spoofing attempt'
  },
  {
    protocol: 'HTTP',
    rule_name: 'HTTP Server Error Burst (5xx Series)',
    priority: 'HIGH',
    condition: 'status_code >= 500 AND status_code < 600',
    description: 'Application gateway timeout, upstream server crash, or bad gateway (502/504)'
  },
  {
    protocol: 'DHCP',
    rule_name: 'DHCP Scope Exhaustion / NAK',
    priority: 'CRITICAL',
    condition: "message_type = 'NAK' OR (message_type = 'DISCOVER' AND assigned_ip IS NULL)",
    description: 'DHCP address pool exhausted or subnet mismatch preventing lease assignment'
  },
  {
    protocol: 'FTP',
    rule_name: 'FTP Repeated Authentication Failure',
    priority: 'MEDIUM',
    condition: 'reply_code = 530',
    description: 'Invalid login credentials or brute-force unauthorized access attempt'
  },
  {
    protocol: 'SMTP',
    rule_name: 'SMTP Mail Relay Rejected',
    priority: 'MEDIUM',
    condition: 'reply_code >= 550',
    description: 'Relay access denied, sender blocked by SPF/RBL, or recipient mailbox unavailable'
  },
  {
    protocol: 'SNMP',
    rule_name: 'SNMP Agent Error Response',
    priority: 'HIGH',
    condition: "error_status != 'noError' AND error_status != '0'",
    description: 'Managed device SNMP agent returned noSuchName, badValue, or genErr on OID polling'
  },
  {
    protocol: 'DNSSEC',
    rule_name: 'DNSSEC Validation Failure',
    priority: 'HIGH',
    condition: "record_type = 'RRSIG' AND key_tag IS NULL",
    description: 'Bogus DNSSEC signature, missing trust anchor, or potential cache poisoning'
  }
];

const PROTO_MODEL_MAP = {
  DHCP: DhcpDetail,
  DNS: DnsDetail,
  DNSSEC: DnssecDetail,
  FTP: FtpDetail,
  HTTP: HttpDetail,
  SMTP: SmtpDetail,
  SNMP: SnmpDetail
};

async function flushBatch(Model, batch) {
  if (!batch || batch.length === 0) return;
  await Model.insertMany(batch, { ordered: false });
  batch.length = 0;
}

async function ingestAllLogs() {
  console.log('================================================================');
  console.log(' INGESTING ALL 45 LOG FILES ACROSS ALL 7 PROTOCOLS INTO DATABASE');
  console.log(` Source Directory: ${LOGS_BASE_DIR}`);
  console.log('================================================================');

  await connectDatabase();

  // 1. Reset all 16 collections and sync declared indexes
  const models = [
    User, CaptureFile, Protocol, LogRecord, ConnectionDetail, PerformanceMetric,
    DhcpDetail, DnsDetail, DnssecDetail, FtpDetail, HttpDetail, SmtpDetail, SnmpDetail,
    FaultRule, FaultDiagnosis, DiagnosisEvidence, Counter
  ];

  for (const M of models) {
    try {
      await M.collection.drop();
    } catch (e) {
      // Collection did not exist
    }
  }

  for (const M of models) {
    try {
      await M.createCollection();
      await M.syncIndexes();
    } catch (e) {
      // index sync
    }
  }
  console.log('[Setup] Cleared collections and refreshed all B-tree indexes.');

  // 2. Seed Protocols
  const protoMap = {};
  for (const p of SUPPORTED_PROTOCOLS) {
    const doc = await Protocol.create(p);
    protoMap[p.protocol_name] = doc.protocol_id;
  }
  await Counter.findByIdAndUpdate('protocol_id', { seq: 7 }, { upsert: true });
  console.log('[Setup] Seeded 7 supported protocols (HTTP, FTP, DNS, DNSSEC, DHCP, SMTP, SNMP).');

  // 3. Seed Fault Rules
  let ruleSeq = 0;
  for (const r of SAMPLE_FAULT_RULES) {
    ruleSeq++;
    await FaultRule.create({
      rule_id: ruleSeq,
      protocol_id: protoMap[r.protocol],
      rule_name: r.rule_name,
      condition: r.condition,
      description: r.description,
      priority: r.priority
    });
  }
  await Counter.findByIdAndUpdate('rule_id', { seq: ruleSeq }, { upsert: true });
  console.log(`[Setup] Seeded ${ruleSeq} fault detection rules.`);

  // 4. Seed User
  const adminUser = new User({
    user_id: 1,
    username: 'network_admin',
    email: 'admin@wirednet.local'
  });
  await adminUser.setPassword('AdminSecurePassword123!');
  await adminUser.save();
  await Counter.findByIdAndUpdate('user_id', { seq: 1 }, { upsert: true });
  console.log('[Setup] Seeded admin user: network_admin.');

  // 5. Ingest All 45 Log Files
  const protocolFolders = ['dhcp', 'dns', 'dnssec', 'ftp', 'http', 'smtp', 'snmp'];
  let fileSeq = 0;
  let logSeq = 0;
  let connSeq = 0;
  let metricSeq = 0;

  const BATCH_SIZE = 1000;
  const logBatch = [];
  const connBatch = [];
  const metricBatch = [];
  const detailBatches = {
    DHCP: [],
    DNS: [],
    DNSSEC: [],
    FTP: [],
    HTTP: [],
    SMTP: [],
    SNMP: []
  };

  const captureFileDocs = [];

  for (const protoFolder of protocolFolders) {
    const protoName = protoFolder.toUpperCase();
    const protoId = protoMap[protoName];
    const folderPath = path.join(LOGS_BASE_DIR, protoFolder);
    if (!fs.existsSync(folderPath)) continue;

    const files = fs.readdirSync(folderPath).filter(f => f.endsWith('.log'));
    console.log(`[Processing] Protocol ${protoName}: ${files.length} log file(s)...`);

    for (const fileName of files) {
      fileSeq++;
      const filePath = path.join(folderPath, fileName);
      const stat = fs.statSync(filePath);

      // Create CaptureFile record
      const capDoc = {
        file_id: fileSeq,
        user_id: 1,
        file_name: fileName,
        file_type: 'log',
        file_size: stat.size,
        upload_time: new Date(),
        processing_status: 'PROCESSED'
      };
      captureFileDocs.push(capDoc);

      const content = fs.readFileSync(filePath, 'utf8');
      const lines = content.split('\n');

      for (const line of lines) {
        if (!/^\d{6}/.test(line.trim())) continue;

        const parsed = parsePacketLine(line);
        if (!parsed) continue;

        logSeq++;
        connSeq++;

        // 1. LogRecord
        logBatch.push({
          log_id: logSeq,
          file_id: fileSeq,
          protocol_id: protoId,
          timestamp: new Date(parsed.timestamp),
          log_data: parsed.rawLine,
          event_type: `${protoName}_${parsed.proto}`
        });

        // 2. ConnectionDetail (1:0..1 uniqueness on log_id)
        connBatch.push({
          connection_id: connSeq,
          detail_id: connSeq,
          log_id: logSeq,
          source_ip: parsed.srcIp,
          source_port: parsed.srcPort,
          destination_ip: parsed.dstIp,
          destination_port: parsed.dstPort,
          transport_protocol: parsed.proto
        });

        // 3. Protocol Specific Detail (log_id as PK/FK)
        const details = deriveProtocolDetails(protoName, parsed, fileName);
        detailBatches[protoName].push({
          log_id: logSeq,
          ...details
        });

        // 4. Performance Metrics
        metricSeq++;
        metricBatch.push({
          metric_id: metricSeq,
          log_id: logSeq,
          file_id: fileSeq,
          metric_name: 'frame_length',
          metric_value: parsed.frameLen,
          unit: 'bytes',
          calculated_time: new Date(parsed.timestamp)
        });

        metricSeq++;
        const payloadVal = parsed.proto === 'TCP' ? (parsed.tcp.payload || 0) : (parsed.udp.udpLen || 0);
        metricBatch.push({
          metric_id: metricSeq,
          log_id: logSeq,
          file_id: fileSeq,
          metric_name: 'payload_bytes',
          metric_value: payloadVal,
          unit: 'bytes',
          calculated_time: new Date(parsed.timestamp)
        });

        // Flush when batch limit is reached
        if (logBatch.length >= BATCH_SIZE) {
          await flushBatch(LogRecord, logBatch);
          await flushBatch(ConnectionDetail, connBatch);
          await flushBatch(PerformanceMetric, metricBatch);
          for (const pKey of Object.keys(detailBatches)) {
            await flushBatch(PROTO_MODEL_MAP[pKey], detailBatches[pKey]);
          }
        }
      }
    }
  }

  // Insert all capture file records
  await CaptureFile.insertMany(captureFileDocs, { ordered: false });

  // Flush remaining buffers
  await flushBatch(LogRecord, logBatch);
  await flushBatch(ConnectionDetail, connBatch);
  await flushBatch(PerformanceMetric, metricBatch);
  for (const pKey of Object.keys(detailBatches)) {
    await flushBatch(PROTO_MODEL_MAP[pKey], detailBatches[pKey]);
  }

  console.log(`[Ingestion] Ingested ${fileSeq} files and ${logSeq} complete log records.`);

  // 6. Seed Diagnoses and Evidence referencing real ingested logs
  const httpLog = await LogRecord.findOne({ protocol_id: protoMap['HTTP'] });
  const httpRule = await FaultRule.findOne({ protocol_id: protoMap['HTTP'] });
  if (httpRule && httpLog) {
    const diag1 = await FaultDiagnosisService.submitDiagnosis({
      rule_id: httpRule.rule_id,
      fault_name: 'HTTP_STATUS_EXCEPTION',
      severity: 'HIGH',
      description: 'HTTP connection encountered abnormal status code during file request.',
      status: 'ACTIVE',
      evidences: [
        {
          log_id: httpLog.log_id,
          evidence_description: `HTTP log #${httpLog.log_id}: Status anomaly detected on HTTP stream with payload latency metric.`
        }
      ]
    });
    console.log(`[Diagnosis] Seeded diagnosis #${diag1.diagnosis_id} with evidence for HTTP.`);
  }

  const dnsLog = await LogRecord.findOne({ protocol_id: protoMap['DNS'] });
  const dnsRule = await FaultRule.findOne({ protocol_id: protoMap['DNS'] });
  if (dnsRule && dnsLog) {
    const diag2 = await FaultDiagnosisService.submitDiagnosis({
      rule_id: dnsRule.rule_id,
      fault_name: 'DNS_RESOLUTION_ANOMALY',
      severity: 'HIGH',
      description: 'DNS query resolution anomaly detected on external nameserver.',
      status: 'ACTIVE',
      evidences: [
        {
          log_id: dnsLog.log_id,
          evidence_description: `DNS log #${dnsLog.log_id}: Hostname lookup transaction verified against authoritative zone.`
        }
      ]
    });
    console.log(`[Diagnosis] Seeded diagnosis #${diag2.diagnosis_id} with evidence for DNS.`);
  }

  // 7. Update Sequence Counters
  await Counter.findByIdAndUpdate('file_id', { seq: fileSeq }, { upsert: true });
  await Counter.findByIdAndUpdate('log_id', { seq: logSeq }, { upsert: true });
  await Counter.findByIdAndUpdate('connection_id', { seq: connSeq }, { upsert: true });
  await Counter.findByIdAndUpdate('metric_id', { seq: metricSeq }, { upsert: true });
  await Counter.findByIdAndUpdate('diagnosis_id', { seq: 2 }, { upsert: true });
  await Counter.findByIdAndUpdate('evidence_id', { seq: 2 }, { upsert: true });

  console.log('================================================================');
  console.log(' ALL 16 TABLES POPULATED IN MONGODB COMPASS (fault_diagnosis_db)');
  console.log('================================================================');

  const counts = {
    users: await User.countDocuments(),
    capture_files: await CaptureFile.countDocuments(),
    protocols: await Protocol.countDocuments(),
    log_records: await LogRecord.countDocuments(),
    connection_details: await ConnectionDetail.countDocuments(),
    performance_metrics: await PerformanceMetric.countDocuments(),
    dhcp_details: await DhcpDetail.countDocuments(),
    dns_details: await DnsDetail.countDocuments(),
    dnssec_details: await DnssecDetail.countDocuments(),
    ftp_details: await FtpDetail.countDocuments(),
    http_details: await HttpDetail.countDocuments(),
    smtp_details: await SmtpDetail.countDocuments(),
    snmp_details: await SnmpDetail.countDocuments(),
    fault_rules: await FaultRule.countDocuments(),
    fault_diagnoses: await FaultDiagnosis.countDocuments(),
    diagnosis_evidences: await DiagnosisEvidence.countDocuments()
  };

  for (const [col, c] of Object.entries(counts)) {
    console.log(`  ${col.padEnd(25)} : ${c} documents`);
  }
  console.log('================================================================');

  await closeConnection();
  return counts;
}

if (require.main === module) {
  ingestAllLogs()
    .then(() => process.exit(0))
    .catch((err) => {
      console.error('[Ingest Error]', err);
      process.exit(1);
    });
}

module.exports = ingestAllLogs;
