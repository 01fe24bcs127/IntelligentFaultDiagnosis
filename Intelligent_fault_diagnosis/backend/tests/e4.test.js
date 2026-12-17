/**
 * Engine E4: Protocol Fault Analysis Engine Verification Test Suite (Phase 5)
 * Tests all 9 mandatory scenarios + E4 HTTP API routes:
 * 1. Normal input (fault detection across protocols)
 * 2. Empty input
 * 3. Invalid or malformed records
 * 4. Missing attributes
 * 5. Duplicate records
 * 6. Identical timestamps (Merge Sort stability)
 * 7. Multiple abnormal events within a time window (Sliding Window + Deque + Escalation)
 * 8. Records belonging to different protocols (all 7 protocols + Linear Search filtering)
 * 9. Cases where no fault is detected (healthy traffic + below-threshold tracked flows)
 * 10. HTTP API integration (GET /api/e4/rules & POST /api/e4/analyze)
 */

const assert = require('assert');
const http = require('http');
const { app } = require('../server');
const { connectDatabase, closeConnection } = require('../config/database');
const { linearSearchRecords } = require('../services/e4/e4LinearSearch');
const { mergeSortHitsByTime, Deque, analyzeSlidingWindow } = require('../services/e4/e4Correlator');
const { analyzeRecords } = require('../services/e4/e4Engine');

let server;
let baseUrl;

function makeRequest(method, reqPath, body = null) {
  return new Promise((resolve, reject) => {
    const url = new URL(reqPath, baseUrl);
    const headers = {};
    let payload = null;
    if (body !== null) {
      payload = JSON.stringify(body);
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }

    const req = http.request(url, { method, headers }, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => {
        let parsed = data;
        try { parsed = JSON.parse(data); } catch (_) {}
        resolve({ status: res.statusCode, body: parsed });
      });
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function runE4Tests() {
  console.log('================================================================');
  console.log(' STARTING ENGINE E4 PROTOCOL FAULT ANALYSIS TEST SUITE');
  console.log('================================================================');

  let passed = 0;
  let failed = 0;
  const records = [];

  async function test(id, name, expectedDesc, fn) {
    process.stdout.write(`- [${id}] ${name}... `);
    try {
      const observedDesc = await fn();
      console.log('[PASS]');
      passed++;
      records.push({ id, name, expected: expectedDesc, observed: observedDesc || 'Passed', status: 'PASS' });
    } catch (err) {
      console.log('[FAIL]');
      console.error(`  Error: ${err.message}`);
      failed++;
      records.push({ id, name, expected: expectedDesc, observed: err.message, status: 'FAIL' });
    }
  }

  try {
    // 1. Normal input
    await test('E4-T01', 'Normal input with abnormal HTTP 502 & DHCP REQUEST without reply', 'Detects HTTP-01 (HIGH) and DHCP-01 (HIGH)', async () => {
      const res = analyzeRecords([
        { log_id: 1, protocol_name: 'HTTP', timestamp: '2026-12-15T10:00:00Z', connection_detail: { source_ip: '10.0.0.5', destination_ip: '93.184.216.34' }, protocol_detail: { method: 'GET', uri: '/api', status_code: 502 } },
        { log_id: 2, protocol_name: 'DHCP', timestamp: '2026-12-15T10:00:05Z', connection_detail: { source_ip: '192.168.0.3', destination_ip: '192.168.0.1' }, protocol_detail: { message_type: 'REQUEST' } }
      ]);
      assert.strictEqual(res.success, true);
      assert.strictEqual(res.summary.faults_detected, 2);
      const ids = res.diagnoses.map((d) => d.catalogue_fault_id).sort();
      assert.deepStrictEqual(ids, ['DHCP-01', 'HTTP-01']);
      return `Detected ${ids.join(', ')} cleanly`;
    });

    // 2. Empty input
    await test('E4-T02', 'Empty input array & non-array input', 'Returns 0 faults and 0 crashes', async () => {
      const r1 = analyzeRecords([]);
      assert.strictEqual(r1.success, true);
      assert.strictEqual(r1.summary.total_records_received, 0);
      assert.strictEqual(r1.summary.faults_detected, 0);

      const r2 = analyzeRecords(null);
      assert.strictEqual(r2.success, true);
      assert.strictEqual(r2.summary.faults_detected, 0);
      return 'Empty [] and null both returned 0 faults safely';
    });

    // 3. Invalid or malformed records
    await test('E4-T03', 'Invalid or malformed records skipped safely', 'Skips null, string, empty object, and unsupported protocol', async () => {
      const res = analyzeRecords([
        null,
        'corrupted-line',
        12345,
        {},
        { log_id: 9, protocol_name: 'GOPHER' },
        { log_id: 10, protocol_name: 'SNMP', timestamp: '2026-12-15T10:00:00Z', connection_detail: { source_ip: '10.0.0.1', destination_ip: '10.0.0.2' }, protocol_detail: { community: 'public' } }
      ]);
      assert.strictEqual(res.summary.malformed_skipped, 5);
      assert.strictEqual(res.summary.valid_records, 1);
      assert.strictEqual(res.summary.faults_detected, 1);
      assert.strictEqual(res.diagnoses[0].catalogue_fault_id, 'SNMP-01');
      return `Skipped ${res.summary.malformed_skipped} malformed, analyzed 1 valid SNMP-01`;
    });

    // 4. Missing attributes
    await test('E4-T04', 'Records with missing timestamp, IPs, and details', 'Analyzes without throwing TypeError', async () => {
      const res = analyzeRecords([
        { log_id: 21, protocol_name: 'DNS' }, // no timestamp, no IPs, no details
        { log_id: 22, protocol_name: 'DHCP', protocol_detail: { message_type: 'NAK' } } // missing timestamp & IPs
      ]);
      assert.strictEqual(res.summary.valid_records, 2);
      assert.strictEqual(res.summary.faults_detected, 1);
      assert.strictEqual(res.diagnoses[0].catalogue_fault_id, 'DHCP-03');
      return `Handled missing fields; detected ${res.diagnoses[0].catalogue_fault_id}`;
    });

    // 5. Duplicate records
    await test('E4-T05', 'Duplicate records deduplicate evidence_log_ids', 'Keeps unique evidence_log_ids without duplicates', async () => {
      const dup = {
        log_id: 31,
        protocol_name: 'HTTP',
        timestamp: '2026-12-15T10:00:00Z',
        connection_detail: { source_ip: '10.0.0.7', destination_ip: '10.0.0.80' },
        protocol_detail: { method: 'GET', uri: '/bad', status_code: 404 }
      };
      const res = analyzeRecords([dup, { ...dup }]);
      assert.strictEqual(res.summary.faults_detected, 1);
      assert.strictEqual(res.diagnoses[0].occurrence_count, 2);
      assert.deepStrictEqual(res.diagnoses[0].evidence_log_ids, [31]);
      return `occurrence_count=2, deduplicated evidence_log_ids=[31]`;
    });

    // 6. Identical timestamps (Merge Sort stability)
    await test('E4-T06', 'Identical timestamps preserve original relative order (Merge Sort)', 'Stable chronological order on equal timestamps', async () => {
      const sameTs = Date.parse('2026-12-15T10:05:00Z');
      const earlierTs = Date.parse('2026-12-15T10:01:00Z');
      const items = [
        { record: { log_id: 1, timestamp_ms: sameTs } },
        { record: { log_id: 2, timestamp_ms: earlierTs } },
        { record: { log_id: 3, timestamp_ms: sameTs } },
        { record: { log_id: 4, timestamp_ms: sameTs } }
      ];
      const sorted = mergeSortHitsByTime(items);
      const order = sorted.map((x) => x.record.log_id);
      assert.deepStrictEqual(order, [2, 1, 3, 4]);
      return `Sorted order: [${order.join(', ')}] (1, 3, 4 preserved)`;
    });

    // 7. Multiple abnormal events within a time window (Sliding Window + Deque + Escalation)
    await test('E4-T07', 'Sliding window burst detection & severity escalation', 'Evicts stale events via Deque and escalates DNS-01 -> HIGH & FTP-01 -> CRITICAL', async () => {
      // Test Deque O(1) operations directly
      const dq = new Deque();
      dq.pushBack('A'); dq.pushBack('B');
      assert.strictEqual(dq.popFront(), 'A');
      assert.strictEqual(dq.size(), 1);

      // DNS-01: 1 old NXDOMAIN at 10:00:00 + 5 within 60s at 10:05:00..10:05:40 -> peak 5 -> HIGH
      const dnsBurst = [
        { log_id: 40, protocol_name: 'DNS', timestamp: '2026-12-15T10:00:00Z', connection_detail: { source_ip: '10.1.1.1', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'stale.local', response_code: 'NXDOMAIN' } },
        ...[1, 2, 3, 4, 5].map((i) => ({
          log_id: 40 + i,
          protocol_name: 'DNS',
          timestamp: `2026-12-15T10:05:${String(i * 5).padStart(2, '0')}Z`,
          connection_detail: { source_ip: '10.1.1.1', destination_ip: '8.8.8.8' },
          protocol_detail: { query_name: `q${i}.local`, response_code: 'NXDOMAIN' }
        }))
      ];
      const dnsRes = analyzeRecords(dnsBurst);
      assert.strictEqual(dnsRes.diagnoses[0].peak_in_window, 5);
      assert.strictEqual(dnsRes.diagnoses[0].severity, 'HIGH');

      // FTP-01: 30 connections in 30s -> CRITICAL
      const ftpFlood = Array.from({ length: 30 }, (_, i) => ({
        log_id: 100 + i,
        protocol_name: 'FTP',
        timestamp: `2026-12-15T10:10:${String(i).padStart(2, '0')}Z`,
        connection_detail: { source_ip: '192.168.56.1', destination_ip: '192.168.56.101', destination_port: 21 },
        protocol_detail: { command: 'USER' }
      }));
      const ftpRes = analyzeRecords(ftpFlood);
      assert.strictEqual(ftpRes.diagnoses[0].catalogue_fault_id, 'FTP-01');
      assert.strictEqual(ftpRes.diagnoses[0].severity, 'CRITICAL');
      assert.strictEqual(ftpRes.diagnoses[0].peak_in_window, 30);

      // Verify analyzeSlidingWindow explicitly
      const winCheck = analyzeSlidingWindow([{ record: { timestamp_ms: 1000 } }, { record: { timestamp_ms: 70000 } }], 60);
      assert.strictEqual(winCheck.peakInWindow, 1);

      return 'DNS-01 escalated to HIGH (peak=5), FTP-01 escalated to CRITICAL (peak=30)';
    });

    // 8. Records belonging to different protocols (all 7 + Linear Search filter)
    await test('E4-T08', 'Multi-protocol detection across all 7 protocols & Linear Search filter', 'Detects faults across DHCP, DNS, DNSSEC, HTTP, FTP, SNMP, SMTP and filters cleanly', async () => {
      const mixed = [
        { log_id: 201, protocol_name: 'DHCP', timestamp: '2026-12-15T11:00:00Z', connection_detail: { source_ip: '192.168.0.3', destination_ip: '192.168.0.1' }, protocol_detail: { message_type: 'DECLINE' } },
        { log_id: 202, protocol_name: 'DNS', timestamp: '2026-12-15T11:00:01Z', connection_detail: { source_ip: '10.0.0.2', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'huge.ttl', TTLs: [4294967295] } },
        { log_id: 203, protocol_name: 'DNSSEC', timestamp: '2026-12-15T11:00:02Z', connection_detail: { source_ip: '10.0.0.2', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'upenn.edu', algorithm: 5 } },
        { log_id: 204, protocol_name: 'HTTP', timestamp: '2026-12-15T11:00:03Z', connection_detail: { source_ip: '10.0.0.3', destination_ip: '93.184.216.34' }, protocol_detail: { status_code: 400, uri: '/%' } },
        { log_id: 205, protocol_name: 'FTP', timestamp: '2026-12-15T11:00:04Z', connection_detail: { source_ip: '10.0.0.4', destination_ip: '10.0.0.50' }, protocol_detail: { username: 'anonymous' } },
        { log_id: 206, protocol_name: 'SNMP', timestamp: '2026-12-15T11:00:05Z', connection_detail: { source_ip: '10.0.0.5', destination_ip: '10.0.0.60' }, protocol_detail: { set_requests: 1, community: 'secure_v3' } },
        { log_id: 207, protocol_name: 'SMTP', timestamp: '2026-12-15T11:00:06Z', connection_detail: { source_ip: '10.0.0.6', destination_ip: '10.0.0.70', destination_port: 25 }, protocol_detail: { reply_code: 550 } }
      ];

      const allRes = analyzeRecords(mixed);
      const protosDetected = new Set(allRes.diagnoses.map((d) => d.protocol_name));
      assert.strictEqual(protosDetected.size, 7);

      // Filter only SNMP via Linear Search
      const snmpOnly = analyzeRecords(mixed, { filters: { protocol_name: 'SNMP' } });
      assert.strictEqual(snmpOnly.summary.filtered_records, 1);
      assert.strictEqual(snmpOnly.diagnoses[0].catalogue_fault_id, 'SNMP-03');

      // Direct Linear Search check
      const ls = linearSearchRecords(allRes.diagnoses, {});
      assert.strictEqual(ls.scannedCount, allRes.diagnoses.length);

      return `All 7 protocols detected; Linear Search isolated SNMP-03`;
    });

    // 9. Cases where no fault is detected
    await test('E4-T09', 'Healthy traffic & below-threshold flows produce 0 faults', 'Returns faults_detected = 0', async () => {
      const healthy = [
        { log_id: 301, protocol_name: 'HTTP', timestamp: '2026-12-15T12:00:00Z', connection_detail: { source_ip: '10.0.0.1', destination_ip: '10.0.0.2' }, protocol_detail: { method: 'GET', uri: '/index.html', status_code: 200 } },
        { log_id: 302, protocol_name: 'DNS', timestamp: '2026-12-15T12:00:01Z', connection_detail: { source_ip: '10.0.0.1', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'example.com', response_code: 'NOERROR', answer_count: 1, is_response: true, RD: true, RA: true } },
        { log_id: 303, protocol_name: 'DHCP', timestamp: '2026-12-15T12:00:02Z', connection_detail: { source_ip: '10.0.0.99', destination_ip: '10.0.0.1' }, protocol_detail: { message_type: 'ACK', server_addr: '10.0.0.1', assigned_ip: '10.0.0.99' } },
        { log_id: 304, protocol_name: 'FTP', timestamp: '2026-12-15T12:00:03Z', connection_detail: { source_ip: '10.0.0.1', destination_ip: '10.0.0.50', destination_port: 21 }, protocol_detail: { command: 'USER', username: 'alice' } },
        { log_id: 305, protocol_name: 'SNMP', timestamp: '2026-12-15T12:00:04Z', connection_detail: { source_ip: '10.0.0.1', destination_ip: '10.0.0.60' }, protocol_detail: { snmp_version: 'v3', community: 'private_corp_key', get_requests: 2, get_responses: 2, set_requests: 0 } }
      ];
      const res = analyzeRecords(healthy);
      assert.strictEqual(res.summary.valid_records, 5);
      assert.strictEqual(res.summary.faults_detected, 0);
      assert.deepStrictEqual(res.diagnoses, []);
      return '5 healthy records across 5 protocols -> 0 faults';
    });

    // 10. HTTP API integration tests
    await connectDatabase();
    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        baseUrl = `http://127.0.0.1:${server.address().port}`;
        resolve();
      });
    });

    await test('E4-T10', 'HTTP API GET /api/e4/rules & POST /api/e4/analyze (in-memory & DB)', 'Returns HTTP 200 with structured E4 diagnoses', async () => {
      const r1 = await makeRequest('GET', '/api/e4/rules?protocol=DNS');
      assert.strictEqual(r1.status, 200);
      assert.strictEqual(r1.body.count, 5);

      const r2 = await makeRequest('POST', '/api/e4/analyze', {
        records: [
          { log_id: 501, protocol_name: 'SNMP', timestamp: '2026-12-15T12:00:00Z', connection_detail: { source_ip: '10.0.0.8', destination_ip: '10.0.0.9' }, protocol_detail: { community: 'public' } }
        ]
      });
      assert.strictEqual(r2.status, 200);
      assert.strictEqual(r2.body.diagnoses[0].catalogue_fault_id, 'SNMP-01');

      const r3 = await makeRequest('POST', '/api/e4/analyze', { file_id: 1, save: false });
      assert.strictEqual(r3.status, 200);
      assert.ok(r3.body.diagnoses.length > 0);

      const r4 = await makeRequest('POST', '/api/e4/analyze', {});
      assert.strictEqual(r4.status, 400);

      return `GET rules=5 DNS rules; POST in-memory=SNMP-01; POST file_id=1 -> ${r3.body.diagnoses.length} faults; invalid=400`;
    });

    console.log('================================================================');
    console.log(` RESULTS: ${passed} PASSED, ${failed} FAILED (TOTAL ${passed + failed} TESTS)`);
    console.log('================================================================');
  } finally {
    if (server) server.close();
    await closeConnection();
  }

  process.exit(failed > 0 ? 1 : 0);
}

runE4Tests();
