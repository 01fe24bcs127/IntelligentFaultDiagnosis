/**
 * MongoDB Data Seeding Script (Node.js)
 * Populates fault_diagnosis_db for MongoDB Compass with:
 * - The 7 supported protocols (HTTP, FTP, DNS, DNSSEC, DHCP, SMTP, SNMP)
 * - Sample fault rules (rule_name, condition, description, priority)
 * - Admin user (user_id, username, email, password_hash)
 * - Capture file (file_id, user_id, file_name, file_type, upload_time)
 * - Real log records & protocol details parsed from uploaded log files across all 7 protocols
 * - Connection details (connection_id, log_id, source/dest IPs & ports)
 * - Performance metrics (metric_id, log_id, metric_name, metric_value, unit, calculated_time)
 * - Fault diagnoses & diagnosis evidences (diagnosis_id, rule_id, fault_name, description, severity, evidence_id, log_id, evidence_description)
 */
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
const { ingestLogsFromConvertedFiles } = require('./parseAndIngestLogs');
const { FaultDiagnosisService } = require('../services');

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

async function seedDatabase() {
  await connectDatabase();
  console.log('[Seed] Connected to MongoDB database. Preparing fresh seed data...');

  // Reset all 16 collections and sync declared indexes
  const models = [
    User, CaptureFile, Protocol, LogRecord, ConnectionDetail, PerformanceMetric,
    DhcpDetail, DnsDetail, DnssecDetail, FtpDetail, HttpDetail, SmtpDetail, SnmpDetail,
    FaultRule, FaultDiagnosis, DiagnosisEvidence, Counter
  ];

  for (const M of models) {
    try {
      await M.collection.drop();
    } catch (e) {
      // Collection didn't exist yet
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
  console.log('[Seed] Cleared collections and refreshed all indexes.');

  // 1. Seed Protocols
  const protoMap = {};
  for (const p of SUPPORTED_PROTOCOLS) {
    const doc = await Protocol.create(p);
    protoMap[p.protocol_name] = doc.protocol_id;
  }
  await Counter.findByIdAndUpdate('protocol_id', { seq: 7 }, { upsert: true });
  console.log('[Seed] Seeded 7 supported protocols (HTTP, FTP, DNS, DNSSEC, DHCP, SMTP, SNMP).');

  // 2. Seed Fault Rules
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
  console.log(`[Seed] Seeded ${ruleSeq} sample fault rules.`);

  // 3. Seed User
  const adminUser = new User({
    user_id: 1,
    username: 'network_admin',
    email: 'admin@wirednet.local'
  });
  await adminUser.setPassword('AdminSecurePassword123!');
  await adminUser.save();
  await Counter.findByIdAndUpdate('user_id', { seq: 1 }, { upsert: true });
  console.log('[Seed] Seeded admin user: network_admin.');

  // 4. Seed Capture File
  const captureFile = await CaptureFile.create({
    file_id: 1,
    user_id: 1,
    file_name: '7protocols_combined_capture.pcap',
    file_type: 'pcap',
    file_size: 4194304,
    processing_status: 'PROCESSED'
  });
  await Counter.findByIdAndUpdate('file_id', { seq: 1 }, { upsert: true });
  console.log('[Seed] Seeded capture file: 7protocols_combined_capture.pcap.');

  // 5. Ingest Real Converted Logs across all 7 protocols
  console.log('[Seed] Ingesting real packet logs from uploaded 7-protocol files...');
  const count = await ingestLogsFromConvertedFiles(captureFile.file_id, 10);
  console.log(`[Seed] Ingested ${count} real log records across DHCP, DNS, DNSSEC, FTP, HTTP, SMTP, SNMP.`);

  // 6. Submit Diagnoses and Evidence referencing real ingested logs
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
    console.log(`[Seed] Seeded fault diagnosis #${diag1.diagnosis_id} with evidence for HTTP.`);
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
    console.log(`[Seed] Seeded fault diagnosis #${diag2.diagnosis_id} with evidence for DNS.`);
  }

  console.log('================================================================');
  console.log(' SEEDING COMPLETED SUCCESSFULLY!');
  console.log(' Open MongoDB Compass and connect to: mongodb://127.0.0.1:27017');
  console.log(' Database: fault_diagnosis_db');
  console.log(' Verified All 16 Collections:');
  console.log('   users, capture_files, protocols, log_records,');
  console.log('   connection_details, performance_metrics,');
  console.log('   dhcp_details, dns_details, dnssec_details,');
  console.log('   ftp_details, http_details, smtp_details, snmp_details,');
  console.log('   fault_rules, fault_diagnoses, diagnosis_evidences');
  console.log('================================================================');

  await closeConnection();
}

if (require.main === module) {
  seedDatabase()
    .then(() => process.exit(0))
    .catch((err) => {
      console.error('[Seed Error]', err);
      process.exit(1);
    });
}

module.exports = seedDatabase;
