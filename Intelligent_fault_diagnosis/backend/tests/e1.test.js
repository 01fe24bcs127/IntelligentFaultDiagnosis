/**
 * Engine E1: Comprehensive Verification Test Suite
 * Tests Data Ingestion, Storage & Indexing, Query Processing, Authentication,
 * Database Integrity, and Disconnection/Reconnection (HTTP 503 DB_UNAVAILABLE).
 */
const assert = require('assert');
const { connectDatabase, closeConnection, validateConnection, mongoose } = require('../config/database');
const { app } = require('../server');
const http = require('http');

let server;
let baseUrl;

function makeRequest(method, path, body = null, headers = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(path, baseUrl);
    const reqHeaders = { ...headers };
    let reqBody = null;

    if (body) {
      reqBody = JSON.stringify(body);
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(reqBody);
    }

    const req = http.request(
      url,
      {
        method,
        headers: reqHeaders
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          let parsed;
          try {
            parsed = JSON.parse(data);
          } catch (e) {
            parsed = data;
          }
          resolve({ status: res.statusCode, headers: res.headers, body: parsed });
        });
      }
    );

    req.on('error', reject);
    if (reqBody) req.write(reqBody);
    req.end();
  });
}

async function runE1Tests() {
  console.log('================================================================');
  console.log(' STARTING ENGINE E1 COMPREHENSIVE VERIFICATION TESTS');
  console.log('================================================================');

  let passed = 0;
  let failed = 0;

  async function test(name, fn) {
    process.stdout.write(`- Testing ${name}... `);
    try {
      await fn();
      console.log('[PASS]');
      passed++;
    } catch (err) {
      console.log('[FAIL]');
      console.error(`  Error: ${err.message}`);
      failed++;
    }
  }

  try {
    // 1. Start Server for HTTP testing
    await connectDatabase();
    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const port = server.address().port;
        baseUrl = `http://127.0.0.1:${port}`;
        console.log(`[E1 Test Server] Test server running on ${baseUrl}`);
        resolve();
      });
    });

    // TEST 1: MongoDB Compass Connection Validation
    await test('1. MongoDB Compass Connection & Health Check', async () => {
      const res = await makeRequest('GET', '/api/health');
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.status, 'UP');
      assert.strictEqual(res.body.database.database, 'fault_diagnosis_db');
      assert.strictEqual(res.body.database.success, true);
    });

    // TEST 2: User Registration (Valid User)
    const testUsername = `user_e1_${Date.now()}`;
    const testEmail = `${testUsername}@wirednet.local`;
    let userToken = '';

    await test('2. Auth - Valid User Registration', async () => {
      const res = await makeRequest('POST', '/api/auth/register', {
        username: testUsername,
        email: testEmail,
        password: 'Password@123'
      });
      assert.strictEqual(res.status, 201);
      assert.strictEqual(res.body.success, true);
      assert.ok(res.body.data.user_id);
      assert.strictEqual(res.body.data.username, testUsername);
      assert.ok(res.body.data.token);
      userToken = res.body.data.token;
    });

    // TEST 3: User Registration - Duplicate Username Rejection
    await test('3. Auth - Duplicate Registration Rejection', async () => {
      const res = await makeRequest('POST', '/api/auth/register', {
        username: testUsername,
        email: `other_${testEmail}`,
        password: 'Password@123'
      });
      assert.strictEqual(res.status, 409);
      assert.strictEqual(res.body.success, false);
      assert.strictEqual(res.body.error.code, 'USERNAME_TAKEN');
    });

    // TEST 4: User Registration - Validation Failure (Short Password)
    await test('4. Auth - Password Validation Failure', async () => {
      const res = await makeRequest('POST', '/api/auth/register', {
        username: 'some_user_xyz',
        email: 'some_user@wirednet.local',
        password: '123' // too short
      });
      assert.strictEqual(res.status, 400);
      assert.strictEqual(res.body.success, false);
      assert.strictEqual(res.body.error.code, 'WEAK_PASSWORD');
    });

    // TEST 5: User Login - Success
    await test('5. Auth - User Login with Correct Credentials', async () => {
      const res = await makeRequest('POST', '/api/auth/login', {
        username: testUsername,
        password: 'Password@123'
      });
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.ok(res.body.data.token);
    });

    // TEST 6: User Login - Invalid Password
    await test('6. Auth - User Login with Incorrect Password Rejection', async () => {
      const res = await makeRequest('POST', '/api/auth/login', {
        username: testUsername,
        password: 'WrongPassword'
      });
      assert.strictEqual(res.status, 401);
      assert.strictEqual(res.body.success, false);
      assert.strictEqual(res.body.error.code, 'INVALID_CREDENTIALS');
    });

    // TEST 7: Protected Route - Profile Access with Bearer Token
    await test('7. Auth - Protected Route Access with Token', async () => {
      const res = await makeRequest('GET', '/api/auth/me', null, {
        Authorization: `Bearer ${userToken}`
      });
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.strictEqual(res.body.data.username, testUsername);
    });

    // TEST 8: Protected Route - Unauthorized Rejection (NFR04)
    await test('8. Auth - Protected Route Unauthorized Rejection (NFR04)', async () => {
      const res = await makeRequest('GET', '/api/auth/me');
      assert.strictEqual(res.status, 401);
      assert.strictEqual(res.body.success, false);
      assert.strictEqual(res.body.error.code, 'UNAUTHORIZED');
    });

    // TEST 9: Ingest Protocol Data from E2 (POST /api/e1/ingest/protocol-data)
    let sampleLogId = null;
    await test('9. Ingest Protocol Data from Engine E2', async () => {
      const res = await makeRequest('POST', '/api/e1/ingest/protocol-data', {
        file_id: 1,
        records: [
          {
            protocol_name: 'HTTP',
            timestamp: new Date().toISOString(),
            event_type: 'HTTP_GET',
            log_data: 'GET /test-e1 HTTP/1.1 200 OK',
            connection_data: {
              source_ip: '192.168.10.100',
              source_port: 54321,
              destination_ip: '192.168.10.1',
              destination_port: 80,
              transport_protocol: 'TCP'
            },
            protocol_details: {
              http_method: 'GET',
              uri: '/test-e1',
              status_code: 200,
              user_agent: 'TestAgent/1.0',
              http_version: 'HTTP/1.1'
            },
            metrics: [
              { metric_name: 'response_latency', metric_value: 12.4, unit: 'ms' }
            ]
          }
        ]
      });
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.strictEqual(res.body.data.ingested_count, 1);
      assert.strictEqual(res.body.data.status, 'MONITORED');
    });

    // TEST 10: Ingest Protocol Data - Unsupported Protocol Rejection
    await test('10. Ingest Protocol Data - Unsupported Protocol Handling', async () => {
      const res = await makeRequest('POST', '/api/e1/ingest/protocol-data', {
        file_id: 1,
        records: [
          {
            protocol_name: 'BGP', // Unsupported
            timestamp: new Date().toISOString(),
            connection_data: {
              source_ip: '10.0.0.1',
              destination_ip: '10.0.0.2',
              source_port: 179,
              destination_port: 179
            }
          }
        ]
      });
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.data.ingested_count, 0);
      assert.strictEqual(res.body.data.error_count, 1);
    });

    // TEST 11: Ingest Diagnosis from E4 (POST /api/e1/ingest/diagnosis)
    let testDiagnosisId = null;
    await test('11. Ingest Diagnosis Results & Evidence from Engine E4', async () => {
      // Find a real log_id to link as evidence
      const recRes = await makeRequest('GET', '/api/e1/records?limit=1');
      assert.ok(recRes.body.data.length > 0);
      sampleLogId = recRes.body.data[0].log_id;

      const res = await makeRequest('POST', '/api/e1/ingest/diagnosis', {
        file_id: 1,
        diagnoses: [
          {
            rule_id: 2,
            fault_name: 'HTTP 5xx Server Fault Burst',
            description: 'Application server returned multiple 503 Service Unavailable responses',
            severity: 'HIGH',
            evidence_log_ids: [sampleLogId]
          }
        ]
      });
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.strictEqual(res.body.data.diagnoses_count, 1);
      assert.strictEqual(res.body.data.status, 'DIAGNOSED');
      testDiagnosisId = res.body.data.diagnoses[0].diagnosis_id;
    });

    // TEST 12: Query Records with Filters & Pagination (GET /api/e1/records)
    await test('12. Query Records by Protocol & Pagination (NFR02 latency)', async () => {
      const start = Date.now();
      const res = await makeRequest('GET', '/api/e1/records?protocol=HTTP&page=1&limit=5');
      const elapsed = Date.now() - start;

      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.ok(res.body.total >= 1);
      assert.ok(res.body.data.length >= 1);
      assert.strictEqual(res.body.data[0].protocol_name, 'HTTP');
      assert.ok(elapsed < 3000, `Search should complete under 3s (observed: ${elapsed}ms)`);
      console.log(` (response time: ${elapsed}ms)`);
    });

    // TEST 13: Query Metrics (GET /api/e1/metrics)
    await test('13. Query Performance Metrics', async () => {
      const res = await makeRequest('GET', '/api/e1/metrics?file_id=1&limit=10');
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.ok(res.body.data.length >= 1);
    });

    // TEST 14: Query Fault Rules (GET /api/e1/rules)
    await test('14. Query Active Fault Rules for Engine E4', async () => {
      const res = await makeRequest('GET', '/api/e1/rules?protocol=DNS');
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.ok(res.body.data.length >= 1);
      assert.strictEqual(res.body.data[0].protocol, 'DNS');
    });

    // TEST 15: Query Diagnoses with Evidence (GET /api/e1/diagnoses)
    await test('15. Query Fault Diagnoses with Linked Evidence for Engine E5', async () => {
      const res = await makeRequest('GET', '/api/e1/diagnoses?severity=HIGH');
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.ok(res.body.data.length >= 1);
      const match = res.body.data.find((d) => d.diagnosis_id === testDiagnosisId);
      assert.ok(match, 'Inserted test diagnosis should be found');
      assert.ok(match.evidence_list.length >= 1, 'Evidence list should be populated');
      assert.strictEqual(match.evidence_list[0].log_id, sampleLogId);
    });

    // TEST 16: Database Disconnection Handling (HTTP 503 DB_UNAVAILABLE)
    await test('16. Database Disconnection Simulation (HTTP 503 DB_UNAVAILABLE)', async () => {
      // Temporarily mock readyState to disconnected (0)
      const originalReadyState = mongoose.connection.readyState;
      Object.defineProperty(mongoose.connection, 'readyState', { value: 0, writable: true, configurable: true });

      const res = await makeRequest('GET', '/api/e1/records');
      assert.strictEqual(res.status, 503, 'Should return HTTP 503 when database is unavailable');
      assert.strictEqual(res.body.success, false);
      assert.strictEqual(res.body.error.code, 'DB_UNAVAILABLE');

      // Restore readyState to connected (1)
      Object.defineProperty(mongoose.connection, 'readyState', { value: originalReadyState, writable: true, configurable: true });
      const recoveredRes = await makeRequest('GET', '/api/e1/records?limit=1');
      assert.strictEqual(recoveredRes.status, 200, 'Should seamlessly recover when database is back');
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

runE1Tests();
