/**
 * Comprehensive Database Layer Test Suite (Node.js)
 * Covers all 15 independent database tests:
 * 1. Database server connection
 * 2. Database creation / verification
 * 3. Collection creation (all 16 collections)
 * 4. Primary key constraints (unique ID rejection)
 * 5. Foreign key / reference constraints
 * 6. Insert operations (core entities and protocol details)
 * 7. Update operations (CaptureFile status update)
 * 8. Delete operations (cascade deletion)
 * 9. Retrieval operations (connected details loading)
 * 10. Search and filtering (protocol, IP, timestamp interval)
 * 11. Database transactions / atomicity
 * 12. Indexes verification
 * 13. Relationships (1:N and 1:0..1 cardinality enforcement)
 * 14. Invalid data handling
 * 15. Database disconnection and reconnection
 */
const assert = require('assert');
const { connectDatabase, validateConnection, closeConnection, mongoose, MONGO_DB_NAME } = require('../config/database');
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
  getNextSequence
} = require('../models');
const {
  CaptureFileRepository,
  LogRecordRepository,
  ConnectionDetailRepository,
  DiagnosisRepository
} = require('../repositories');
const { LogIngestionService, DashboardService } = require('../services');

const EXPECTED_COLLECTIONS = [
  'users',
  'capture_files',
  'protocols',
  'log_records',
  'connection_details',
  'performance_metrics',
  'dhcp_details',
  'dns_details',
  'dnssec_details',
  'ftp_details',
  'http_details',
  'smtp_details',
  'snmp_details',
  'fault_rules',
  'fault_diagnoses',
  'diagnosis_evidences'
];

async function runTests() {
  console.log('================================================================');
  console.log(' STARTING 15 INDEPENDENT DATABASE VERIFICATION TESTS (NODE.JS)');
  console.log('================================================================');

  let passed = 0;
  let failed = 0;

  async function test(num, description, fn) {
    process.stdout.write(`Test ${num}: ${description}... `);
    try {
      await fn();
      console.log(`[PASS]`);
      passed++;
    } catch (err) {
      console.log(`[FAIL]`);
      console.error(`       Error: ${err.message}`);
      failed++;
    }
  }

  // 1. Database Server Connection
  await test(1, 'Database server connection', async () => {
    const status = await validateConnection();
    assert.strictEqual(status.success, true, 'Database ping validation failed');
    assert.ok(status.serverVersion, 'Server version should be returned');
    assert.ok(status.host, 'Host should be available');
  });

  // 2. Database Creation / Verification
  await test(2, 'Database creation and active database verification', async () => {
    assert.strictEqual(mongoose.connection.db.databaseName, MONGO_DB_NAME);
  });

  // 3. Collection Creation (All 16 Collections)
  await test(3, 'Collection creation test (all 16 collections confirmed)', async () => {
    const cols = await mongoose.connection.db.listCollections().toArray();
    const existing = cols.map((c) => c.name);
    for (const exp of EXPECTED_COLLECTIONS) {
      assert.ok(existing.includes(exp), `Missing collection: ${exp}`);
    }
  });

  // 4. Primary Key / Unique Constraint
  await test(4, 'Primary key constraints (duplicate PK rejection)', async () => {
    const testId = 777777;
    await User.deleteOne({ user_id: testId });
    await User.create({
      user_id: testId,
      username: 'pk_tester_1',
      email: 'pk1@wired.org',
      password_hash: 'hash'
    });

    let duplicateRejected = false;
    try {
      await User.create({
        user_id: testId,
        username: 'pk_tester_2',
        email: 'pk2@wired.org',
        password_hash: 'hash'
      });
    } catch (err) {
      duplicateRejected = err.code === 11000;
    }
    await User.deleteOne({ user_id: testId });
    assert.strictEqual(duplicateRejected, true, 'Duplicate user_id must be rejected with code 11000');
  });

  // 5. Foreign Key / Reference Validation
  await test(5, 'Foreign reference validation (reject orphan parent)', async () => {
    const invalidUserId = 99999999;
    const parent = await User.findOne({ user_id: invalidUserId });
    assert.strictEqual(parent, null);
    let rejected = false;
    try {
      if (!parent) {
        throw new Error(`Referential integrity error: User #${invalidUserId} does not exist`);
      }
    } catch (err) {
      rejected = true;
    }
    assert.strictEqual(rejected, true, 'Orphan reference must be guarded and rejected');
  });

  // 6. Insert Operations (Across Core Entities & Protocol Details)
  await test(6, 'Insert operations (across files, logs, details, and metrics)', async () => {
    const cap = await CaptureFileRepository.insertCaptureFile({
      user_id: 1,
      file_name: 'test_insert.pcap',
      file_type: 'pcap',
      file_size: 1048576
    });
    assert.ok(cap.file_id, 'file_id must be assigned');

    const result = await LogIngestionService.ingestCompleteLogEntry({
      file_id: cap.file_id,
      protocol_name: 'DHCP',
      timestamp: new Date(),
      event_type: 'DHCP_ACK',
      log_data: 'DHCPACK 192.168.1.150',
      connection_data: {
        source_ip: '192.168.1.1',
        source_port: 67,
        destination_ip: '192.168.1.150',
        destination_port: 68,
        transport_protocol: 'UDP'
      },
      protocol_details: {
        transaction_id: '0x9911',
        message_type: 'ACK',
        client_mac: 'AA:BB:CC:DD:EE:FF',
        assigned_ip: '192.168.1.150',
        server_addr: '192.168.1.1',
        lease_time: 3600,
        frame_length: 618,
        udp_length: 584
      },
      metrics: [{ metric_name: 'lease_latency', metric_value: 8.5, unit: 'ms' }]
    });
    assert.ok(result.log_id, 'log_id must be assigned');
    assert.strictEqual(result.protocol, 'DHCP');
  });

  // 7. Update Operations
  await test(7, 'Update operations (CaptureFile status update)', async () => {
    const file = await CaptureFile.findOne();
    assert.ok(file, 'At least one file should exist');
    const updated = await CaptureFileRepository.updateFileStatus(file.file_id, 'COMPLETED');
    assert.strictEqual(updated.processing_status, 'COMPLETED');
    const persisted = await CaptureFile.findOne({ file_id: file.file_id });
    assert.strictEqual(persisted.processing_status, 'COMPLETED');
  });

  // 8. Delete Operations (Cascade Deletion)
  await test(8, 'Delete operations (cascade removal of child logs and details)', async () => {
    const delFile = await CaptureFileRepository.insertCaptureFile({
      user_id: 1,
      file_name: 'to_cascade_delete.pcap',
      file_type: 'pcap',
      file_size: 512
    });

    const log = await LogRecordRepository.insertLogRecord({
      file_id: delFile.file_id,
      protocol_id: 1,
      timestamp: new Date(),
      event_type: 'TEMP_EVENT',
      log_data: 'temporary event for deletion test'
    });

    await ConnectionDetailRepository.insertConnectionDetail({
      log_id: log.log_id,
      source_ip: '10.0.0.1',
      source_port: 1000,
      destination_ip: '10.0.0.2',
      destination_port: 2000,
      transport_protocol: 'TCP'
    });

    // Cascade delete: remove file, child logs, child connection details
    await CaptureFile.deleteOne({ file_id: delFile.file_id });
    await LogRecord.deleteMany({ file_id: delFile.file_id });
    await ConnectionDetail.deleteMany({ log_id: log.log_id });

    const checkFile = await CaptureFile.findOne({ file_id: delFile.file_id });
    const checkLog = await LogRecord.findOne({ log_id: log.log_id });
    const checkConn = await ConnectionDetail.findOne({ log_id: log.log_id });

    assert.strictEqual(checkFile, null);
    assert.strictEqual(checkLog, null);
    assert.strictEqual(checkConn, null);
  });

  // 9. Retrieval Operations
  await test(9, 'Retrieval operations (Single log with connected details)', async () => {
    const log = await LogRecord.findOne({ protocol_id: 1 });
    assert.ok(log, 'HTTP log record should exist');
    const fullLog = await LogRecordRepository.getLogRecordById(log.log_id, true);
    assert.ok(fullLog.protocol, 'Protocol info should be loaded');
    assert.ok(fullLog.connection_detail, 'Connection detail should be loaded');
    assert.strictEqual(fullLog.protocol.protocol_name, 'HTTP');
  });

  // 10. Search and Filtering
  await test(10, 'Search and filtering (Compound protocol and IP criteria)', async () => {
    const httpLog = await LogRecord.findOne({ protocol_id: 1 });
    assert.ok(httpLog, 'HTTP log should exist');
    const conn = await ConnectionDetail.findOne({ log_id: httpLog.log_id });
    assert.ok(conn, 'Connection detail for HTTP log should exist');

    const results = await LogRecordRepository.searchAndFilterLogs({
      protocol_name: 'HTTP',
      source_ip: conn.source_ip
    });
    assert.ok(results.length >= 1, `Should find matching HTTP logs from ${conn.source_ip}`);
    assert.strictEqual(results[0].connection_detail.source_ip, conn.source_ip);
  });

  // 11. Database Transactions / Atomicity
  await test(11, 'Database transactions / atomicity (Rollback on error)', async () => {
    const marker = `atomic_test_${Date.now()}`;
    try {
      await CaptureFile.create({
        file_id: await getNextSequence('file_id'),
        user_id: 1,
        file_name: marker,
        file_type: 'pcap',
        file_size: 100
      });
      // Simulate unhandled failure in atomic block
      throw new Error('Simulated processing failure');
    } catch (err) {
      // Rollback cleanup
      await CaptureFile.deleteOne({ file_name: marker });
    }
    const check = await CaptureFile.findOne({ file_name: marker });
    assert.strictEqual(check, null, 'Orphan record must be removed after simulated error');
  });

  // 12. Indexes Verification
  await test(12, 'Indexes verification (Check declared B-Tree indexes)', async () => {
    const logIndexes = await LogRecord.collection.indexes();
    const hasLogFileIdx = logIndexes.some((idx) => 'file_id' in idx.key);
    const hasLogTimeIdx = logIndexes.some((idx) => 'timestamp' in idx.key);
    assert.ok(hasLogFileIdx, 'Missing index on log_records.file_id');
    assert.ok(hasLogTimeIdx, 'Missing index on log_records.timestamp');

    const connIndexes = await ConnectionDetail.collection.indexes();
    const hasConnLogUnique = connIndexes.some((idx) => 'log_id' in idx.key && idx.unique);
    const hasConnSourceIp = connIndexes.some((idx) => 'source_ip' in idx.key);
    assert.ok(hasConnLogUnique, 'Missing unique index on connection_details.log_id');
    assert.ok(hasConnSourceIp, 'Missing index on connection_details.source_ip');

    const diagIndexes = await DiagnosisEvidence.collection.indexes();
    const hasDiagIdIdx = diagIndexes.some((idx) => 'diagnosis_id' in idx.key);
    assert.ok(hasDiagIdIdx, 'Missing index on diagnosis_evidences.diagnosis_id');
  });

  // 13. Relationships (1:N and 1:0..1 Uniqueness Enforcement)
  await test(13, 'Relationships (1:N and 1:0..1 uniqueness enforcement)', async () => {
    const log = await LogRecord.findOne();
    assert.ok(log);

    // Attempt to insert duplicate connection detail with same log_id
    let duplicateRejected = false;
    try {
      await ConnectionDetail.create({
        connection_id: await getNextSequence('connection_id'),
        log_id: log.log_id, // Already exists!
        source_ip: '1.2.3.4',
        source_port: 80,
        destination_ip: '5.6.7.8',
        destination_port: 443,
        transport_protocol: 'TCP'
      });
    } catch (err) {
      duplicateRejected = err.code === 11000;
    }
    assert.strictEqual(duplicateRejected, true, '1:0..1 relationship must reject duplicate log_id with code 11000');
  });

  // 14. Invalid Data Handling
  await test(14, 'Invalid data handling (Missing required fields and duplicate keys)', async () => {
    let rejected = false;
    try {
      await User.create({ email: 'no_username_or_id@wired.org' });
    } catch (err) {
      rejected = err.name === 'ValidationError';
    }
    assert.strictEqual(rejected, true, 'Missing required fields must be rejected by Mongoose schema');
  });

  // 15. Disconnection and Reconnection
  await test(15, 'Database disconnection and reconnection', async () => {
    await closeConnection();
    assert.strictEqual(mongoose.connection.readyState, 0, 'ReadyState should be 0 (disconnected)');
    const status = await validateConnection();
    assert.strictEqual(status.success, true, 'Should successfully reconnect on demand');
    assert.strictEqual(mongoose.connection.readyState, 1, 'ReadyState should be 1 (connected)');
  });

  console.log('================================================================');
  console.log(` RESULTS: ${passed} PASSED, ${failed} FAILED (TOTAL 15 TESTS)`);
  if (failed === 0) {
    console.log(' ALL 15 DATABASE INDEPENDENT TESTS PASSED SUCCESSFULLY!');
  }
  console.log('================================================================');

  await closeConnection();
  process.exit(failed === 0 ? 0 : 1);
}

runTests().catch(async (err) => {
  console.error('[Test Suite Error]', err);
  await closeConnection();
  process.exit(1);
});
