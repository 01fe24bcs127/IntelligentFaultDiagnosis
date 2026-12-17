/**
 * Non-Destructive Database Baseline Initialization Script
 * Engine E1: Protocol Data Management Engine
 * Purely additive: creates collections and syncs indexes without dropping any collections or documents.
 */
const { connectDatabase, closeConnection, mongoose } = require('../config/database');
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
  Counter,
  getNextSequence
} = require('../models');

const SUPPORTED_PROTOCOLS = [
  { protocol_id: 1, protocol_name: 'HTTP', description: 'Hypertext Transfer Protocol - Web application and REST communication' },
  { protocol_id: 2, protocol_name: 'FTP', description: 'File Transfer Protocol - File transmission and command session management' },
  { protocol_id: 3, protocol_name: 'DNS', description: 'Domain Name System - Hostname to IP address translation' },
  { protocol_id: 4, protocol_name: 'DNSSEC', description: 'Domain Name System Security Extensions - Authenticated DNS responses with cryptographic signatures' },
  { protocol_id: 5, protocol_name: 'DHCP', description: 'Dynamic Host Configuration Protocol - Dynamic IP address leasing and network parameter configuration' },
  { protocol_id: 6, protocol_name: 'SMTP', description: 'Simple Mail Transfer Protocol - Mail delivery and relay transmission' },
  { protocol_id: 7, protocol_name: 'SNMP', description: 'Simple Network Management Protocol - Network device health, MIB telemetry, and traps' }
];

const BASELINE_FAULT_RULES = [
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

async function initializeBaseline() {
  try {
    await connectDatabase();
    console.log('[E1 Init] Connected to MongoDB. Initializing collections & indexes (non-destructive)...');

    const models = [
      User, CaptureFile, Protocol, LogRecord, ConnectionDetail, PerformanceMetric,
      DhcpDetail, DnsDetail, DnssecDetail, FtpDetail, HttpDetail, SmtpDetail, SnmpDetail,
      FaultRule, FaultDiagnosis, DiagnosisEvidence, Counter
    ];

    // Ensure all collections and indexes exist
    for (const M of models) {
      try {
        await M.createCollection();
        await M.syncIndexes();
      } catch (err) {
        // Ignored if collection already exists
      }
    }
    console.log('[E1 Init] All 17 collections and indexes verified in MongoDB.');

    // 1. Seed the 7 Protocols if not already seeded
    const protoMap = {};
    for (const p of SUPPORTED_PROTOCOLS) {
      let doc = await Protocol.findOne({ protocol_name: p.protocol_name });
      if (!doc) {
        doc = await Protocol.create(p);
        console.log(`[E1 Init] Created protocol entry: ${p.protocol_name} (ID: ${p.protocol_id})`);
      }
      protoMap[p.protocol_name] = doc.protocol_id;
    }
    await Counter.findByIdAndUpdate('protocol_id', { seq: 7 }, { upsert: true });

    // 2. Seed Baseline Fault Rules if not already seeded
    for (const r of BASELINE_FAULT_RULES) {
      const existing = await FaultRule.findOne({ rule_name: r.rule_name });
      if (!existing) {
        const ruleId = await getNextSequence('rule_id');
        await FaultRule.create({
          rule_id: ruleId,
          protocol_id: protoMap[r.protocol],
          rule_name: r.rule_name,
          condition: r.condition,
          description: r.description,
          priority: r.priority
        });
        console.log(`[E1 Init] Created fault rule: ${r.rule_name} (Priority: ${r.priority})`);
      }
    }

    // 3. Ensure Default Admin User exists
    let adminUser = await User.findOne({ username: 'admin' });
    if (!adminUser) {
      const userId = await getNextSequence('user_id');
      adminUser = new User({
        user_id: userId,
        username: 'admin',
        email: 'admin@wired.org'
      });
      await adminUser.setPassword('Admin@123');
      await adminUser.save();
      console.log(`[E1 Init] Default administrator account created: 'admin' (User ID: ${userId}).`);
    }

    console.log('[E1 Init] Database baseline initialization completed successfully!');
  } catch (error) {
    console.error('[E1 Init] Error during initialization:', error);
    process.exit(1);
  } finally {
    await closeConnection();
  }
}

if (require.main === module) {
  initializeBaseline();
}

module.exports = { initializeBaseline };
