"""
Comprehensive Database Test Suite
Covers all 15 independent database tests specified in Project Requirements:
1. Database server connection
2. Database creation
3. Table creation (all 16 tables)
4. Primary key constraints
5. Foreign key constraints
6. Insert operations
7. Update operations
8. Delete operations (CASCADE verification)
9. Retrieval operations
10. Search and filtering
11. Database transactions (atomic commit & rollback)
12. Indexes verification
13. Relationships (1:N and 1:0..1 enforcement)
14. Invalid data handling
15. Database disconnection and reconnection
"""
import sys
import os
import unittest
import datetime
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, OperationalError

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from config.database import (
    get_engine,
    get_session_factory,
    get_db_session,
    test_connection,
    close_engine,
    DB_NAME
)
from models import (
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
    DiagnosisEvidence
)
from crud import (
    insert_capture_file,
    get_capture_file,
    update_file_status,
    insert_complete_log_entry,
    get_log_record,
    search_and_filter_logs,
    insert_performance_metric,
    insert_fault_rule,
    insert_complete_diagnosis,
    get_diagnosis,
    get_dashboard_summary
)

EXPECTED_TABLES = [
    "capture_files",
    "connection_details",
    "dhcp_details",
    "diagnosis_evidences",
    "dns_details",
    "dnssec_details",
    "fault_diagnoses",
    "fault_rules",
    "ftp_details",
    "http_details",
    "log_records",
    "performance_metrics",
    "protocols",
    "smtp_details",
    "snmp_details",
    "users"
]

class DatabaseTestSuite(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        """Prepare clean test state and verify active database."""
        conn_res = test_connection()
        if not conn_res.get("success"):
            raise RuntimeError(f"Database setup failure: {conn_res.get('message')}")

    def test_01_server_connection(self):
        """1. Database server connection test."""
        res = test_connection()
        self.assertTrue(res["success"], "Server connection test failed")
        self.assertIn("5.", res["server_version"], "Expected MySQL 5.x server version")
        print(f"\n[PASS] Test 1: Connected to MySQL {res['server_version']} on {res['host']}:{res['port']}")

    def test_02_database_creation(self):
        """2. Database creation and active database verification."""
        engine = get_engine()
        with engine.connect() as conn:
            row = conn.execute(text("SELECT DATABASE();")).fetchone()
            active_db = row[0]
            self.assertEqual(active_db, DB_NAME, f"Expected database '{DB_NAME}', got '{active_db}'")
            print(f"[PASS] Test 2: Active database confirmed as '{active_db}'")

    def test_03_table_creation(self):
        """3. Table creation test (Verify all 16 tables exist)."""
        engine = get_engine()
        with engine.connect() as conn:
            result = conn.execute(text("SHOW TABLES;"))
            existing_tables = [row[0].lower() for row in result.fetchall()]
            for table in EXPECTED_TABLES:
                self.assertIn(table, existing_tables, f"Missing expected table: {table}")
            self.assertEqual(len(existing_tables), 16, f"Expected 16 tables, found {len(existing_tables)}")
            print(f"[PASS] Test 3: Verified all 16 required tables exist in database")

    def test_04_primary_key_constraints(self):
        """4. Primary key constraint test (Duplicate PK insert rejection)."""
        engine = get_engine()
        with engine.connect() as conn:
            # Insert record with explicit PK
            conn.execute(text("REPLACE INTO users (user_id, username, email, password_hash) VALUES (88888, 'pk_test1', 'pk1@test.com', 'hash');"))
            conn.commit()
            # Attempting duplicate insert with INSERT must violate PK constraint
            with self.assertRaises((IntegrityError, Exception)) as ctx:
                with get_db_session() as session:
                    dup_user = User(user_id=88888, username="pk_test2", email="pk2@test.com", password_hash="hash")
                    session.add(dup_user)
            print("[PASS] Test 4: Duplicate primary key insertion was rejected by database constraint")

    def test_05_foreign_key_constraints(self):
        """5. Foreign key constraint test (Orphan FK insertion rejection)."""
        with self.assertRaises(IntegrityError):
            with get_db_session() as session:
                orphan_file = CaptureFile(
                    user_id=9999999,  # Non-existent user
                    file_name="orphan_traffic.pcap",
                    file_format="pcap",
                    file_size=1024
                )
                session.add(orphan_file)
        print("[PASS] Test 5: Foreign key violation correctly prevented orphan record insertion")

    def test_06_insert_operations(self):
        """6. Insert operations test (Across core entities and protocol details)."""
        with get_db_session() as session:
            # 6.1 User
            ts = int(datetime.datetime.now().timestamp())
            u = User(username=f"tester_{ts}", email=f"tester_{ts}@wired.org")
            u.set_password("SecurePassword2026!")
            session.add(u)
            session.flush()
            self.assertIsNotNone(u.user_id)

            # 6.2 CaptureFile
            cf = insert_capture_file(session, u.user_id, "test_run.pcap", "pcap", 500000)
            self.assertIsNotNone(cf.file_id)

            # 6.3 Complete Log Entry (HTTP)
            log = insert_complete_log_entry(
                session=session,
                file_id=cf.file_id,
                protocol_name="HTTP",
                timestamp=datetime.datetime.now(),
                event_type="HTTP_REQUEST",
                raw_record="GET /diagnostics HTTP/1.1",
                connection_data={
                    "source_ip": "10.0.0.50",
                    "source_port": 49152,
                    "destination_ip": "10.0.0.1",
                    "destination_port": 80,
                    "transport_protocol": "TCP"
                },
                protocol_details={
                    "method": "GET",
                    "host": "switch01.local",
                    "uri": "/diagnostics",
                    "status_code": 200,
                    "user_agent": "WiredNetDiagnosticProbe/1.0",
                    "http_version": "HTTP/1.1"
                },
                metrics=[
                    {"name": "round_trip_time", "value": 4.25, "unit": "ms"}
                ]
            )
            self.assertIsNotNone(log.log_id)

            # 6.4 SNMP Log Detail
            log_snmp = insert_complete_log_entry(
                session=session,
                file_id=cf.file_id,
                protocol_name="SNMP",
                timestamp=datetime.datetime.now(),
                event_type="SNMP_GET_RESPONSE",
                raw_record="SNMPv2c Response OID 1.3.6.1.2.1.1.3.0",
                connection_data={
                    "source_ip": "10.0.0.1",
                    "source_port": 161,
                    "destination_ip": "10.0.0.50",
                    "destination_port": 50123,
                    "transport_protocol": "UDP"
                },
                protocol_details={
                    "version": "v2c",
                    "message_type": "GetResponse",
                    "request_id": 987654321,
                    "error_status": "noError",
                    "error_index": 0,
                    "variable_binding_count": 1
                }
            )
            self.assertIsNotNone(log_snmp.log_id)
            print(f"[PASS] Test 6: Successfully inserted User #{u.user_id}, File #{cf.file_id}, HTTP Log #{log.log_id}, SNMP Log #{log_snmp.log_id}")

    def test_07_update_operations(self):
        """7. Update operations test."""
        with get_db_session() as session:
            u = User(username=f"up_user_{datetime.datetime.now().microsecond}", email=f"up_{datetime.datetime.now().microsecond}@wired.org")
            u.set_password("Pass123!")
            session.add(u)
            session.flush()

            cf = insert_capture_file(session, u.user_id, "to_update.pcap", "pcap", 1024, processing_status="PENDING")
            file_id = cf.file_id

        # Update in new session
        with get_db_session() as session:
            updated = update_file_status(session, file_id, "COMPLETED")
            self.assertEqual(updated.processing_status, "COMPLETED")

        # Verify persistence
        with get_db_session() as session:
            persisted = get_capture_file(session, file_id)
            self.assertEqual(persisted.processing_status, "COMPLETED")
            print(f"[PASS] Test 7: CaptureFile #{file_id} status updated to 'COMPLETED' and verified persisted")

    def test_08_delete_operations(self):
        """8. Delete operations test with CASCADE deletion verification."""
        with get_db_session() as session:
            u = User(username=f"del_user_{datetime.datetime.now().microsecond}", email=f"del_{datetime.datetime.now().microsecond}@wired.org")
            u.set_password("Pass123!")
            session.add(u)
            session.flush()

            cf = insert_capture_file(session, u.user_id, "cascade_test.pcap", "pcap", 2048)
            file_id = cf.file_id

            log = insert_complete_log_entry(
                session=session,
                file_id=file_id,
                protocol_name="DNS",
                timestamp=datetime.datetime.now(),
                event_type="DNS_QUERY",
                connection_data={
                    "source_ip": "10.0.0.9",
                    "source_port": 53535,
                    "destination_ip": "8.8.8.8",
                    "destination_port": 53,
                    "transport_protocol": "UDP"
                },
                protocol_details={
                    "query_name": "example.com",
                    "response_code": "NOERROR",
                    "answer_count": 1
                }
            )
            log_id = log.log_id

        # Verify records exist before delete
        with get_db_session() as session:
            self.assertIsNotNone(session.query(CaptureFile).filter_by(file_id=file_id).first())
            self.assertIsNotNone(session.query(LogRecord).filter_by(log_id=log_id).first())
            self.assertIsNotNone(session.query(ConnectionDetail).filter_by(log_id=log_id).first())
            self.assertIsNotNone(session.query(DnsDetail).filter_by(log_id=log_id).first())

            # Delete parent CaptureFile
            cf_to_delete = session.query(CaptureFile).filter_by(file_id=file_id).first()
            session.delete(cf_to_delete)

        # Verify CASCADE removed child log and details
        with get_db_session() as session:
            self.assertIsNone(session.query(CaptureFile).filter_by(file_id=file_id).first())
            self.assertIsNone(session.query(LogRecord).filter_by(log_id=log_id).first(), "LogRecord was not cascaded!")
            self.assertIsNone(session.query(ConnectionDetail).filter_by(log_id=log_id).first(), "ConnectionDetail was not cascaded!")
            self.assertIsNone(session.query(DnsDetail).filter_by(log_id=log_id).first(), "DnsDetail was not cascaded!")
            print(f"[PASS] Test 8: Deletion of CaptureFile #{file_id} correctly cascaded to LogRecord #{log_id} and detail tables")

    def test_09_retrieval_operations(self):
        """9. Retrieval operations test (Single record and relationship loading)."""
        with get_db_session() as session:
            # Query HTTP protocol
            proto = session.query(Protocol).filter_by(protocol_name="HTTP").first()
            self.assertIsNotNone(proto)
            self.assertEqual(proto.protocol_name, "HTTP")

            # Retrieve log record with eager loaded relationship
            log = session.query(LogRecord).filter_by(protocol_id=proto.protocol_id).first()
            self.assertIsNotNone(log)
            loaded_log = get_log_record(session, log.log_id)
            self.assertIsNotNone(loaded_log.protocol)
            self.assertIsNotNone(loaded_log.connection_detail)
            print(f"[PASS] Test 9: Successfully retrieved LogRecord #{log.log_id} with protocol '{loaded_log.protocol.protocol_name}' and connection {loaded_log.connection_detail.source_ip}->{loaded_log.connection_detail.destination_ip}")

    def test_10_search_and_filtering(self):
        """10. Search and filtering test."""
        with get_db_session() as session:
            results = search_and_filter_logs(
                session=session,
                protocol_name="HTTP",
                source_ip="192.168.1.100"
            )
            self.assertGreaterEqual(len(results), 1, "Expected search results for HTTP from 192.168.1.100")
            first = results[0]
            self.assertEqual(first.protocol.protocol_name, "HTTP")
            self.assertEqual(first.connection_detail.source_ip, "192.168.1.100")
            print(f"[PASS] Test 10: Search and filtering returned {len(results)} matching records for protocol=HTTP and source_ip=192.168.1.100")

    def test_11_database_transactions(self):
        """11. Database transactions test (Atomicity and rollback verification)."""
        marker_name = f"atomic_rollback_file_{datetime.datetime.now().microsecond}"
        
        # Test rollback on failure
        with self.assertRaises(ValueError):
            with get_db_session() as session:
                u = session.query(User).first()
                cf = insert_capture_file(session, u.user_id, marker_name, "pcap", 1024)
                # Intentionally trigger an unhandled error inside transaction block
                raise ValueError("Simulated unexpected processing error during ingestion")

        # Verify the file was NOT persisted
        with get_db_session() as session:
            persisted = session.query(CaptureFile).filter_by(file_name=marker_name).first()
            self.assertIsNone(persisted, "Transaction failed to roll back! Orphan record found.")
            print("[PASS] Test 11: Transaction rollback verified — no orphan records remained after simulated error")

    def test_12_indexes(self):
        """12. Indexes verification test."""
        engine = get_engine()
        with engine.connect() as conn:
            # Check indexes on log_records
            res = conn.execute(text("SHOW INDEX FROM log_records;")).fetchall()
            index_names = {row[2] for row in res}
            required_log_indices = ["idx_log_records_file_id", "idx_log_records_protocol_id", "idx_log_records_timestamp"]
            for idx in required_log_indices:
                self.assertIn(idx, index_names, f"Missing index {idx} on log_records")

            # Check indexes on connection_details
            res_conn = conn.execute(text("SHOW INDEX FROM connection_details;")).fetchall()
            conn_indices = {row[2] for row in res_conn}
            self.assertIn("idx_conn_details_source_ip", conn_indices)
            self.assertIn("idx_conn_details_dest_ip", conn_indices)

            # Check index on diagnosis_evidences
            res_diag = conn.execute(text("SHOW INDEX FROM diagnosis_evidences;")).fetchall()
            diag_indices = {row[2] for row in res_diag}
            self.assertIn("idx_diag_evidence_diagnosis_id", diag_indices)
            print("[PASS] Test 12: All required indexes verified on log_records, connection_details, and diagnosis_evidences")

    def test_13_relationships(self):
        """13. Relationships test (1:N and 1:0..1 cardinality enforcement)."""
        with get_db_session() as session:
            u = session.query(User).first()
            # 13.1 Verify 1:N (User -> CaptureFiles)
            self.assertGreaterEqual(len(u.capture_files), 1)

            # 13.2 Verify 1:0..1 enforcement (LOG_RECORD -> CONNECTION_DETAIL)
            log = session.query(LogRecord).first()
            # Attempting to insert a SECOND connection detail with the same log_id must violate UNIQUE constraint
            dup_conn = ConnectionDetail(
                log_id=log.log_id,
                source_ip="1.1.1.1",
                source_port=1000,
                destination_ip="2.2.2.2",
                destination_port=2000,
                transport_protocol="TCP"
            )
            session.add(dup_conn)
            with self.assertRaises(IntegrityError):
                session.flush()
            session.rollback()
            print("[PASS] Test 13: 1:N relationship validated and 1:0..1 cardinality strictly enforced via UNIQUE constraint")

    def test_14_invalid_data_handling(self):
        """14. Invalid data handling (NOT NULL and type validation)."""
        with self.assertRaises(IntegrityError):
            with get_db_session() as session:
                # Missing NOT NULL fields: username and email
                invalid_user = User(password_hash="only_hash_provided")
                session.add(invalid_user)
        print("[PASS] Test 14: Invalid data with missing NOT NULL fields was rejected as expected")

    def test_15_disconnection_and_reconnection(self):
        """15. Database disconnection and reconnection test."""
        # Test clean close
        close_engine()
        # Verify engine re-initializes and connects smoothly
        res = test_connection()
        self.assertTrue(res["success"], "Failed to reconnect after engine close!")
        print(f"[PASS] Test 15: Database engine safely closed and reconnected successfully on demand")

if __name__ == "__main__":
    suite = unittest.TestLoader().loadTestsFromTestCase(DatabaseTestSuite)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if result.wasSuccessful():
        print("\n=======================================================")
        print("ALL 15 DATABASE INDEPENDENT TESTS PASSED SUCCESSFULLY!")
        print("=======================================================")
        sys.exit(0)
    else:
        print("\nFAILED ONE OR MORE TESTS")
        sys.exit(1)
