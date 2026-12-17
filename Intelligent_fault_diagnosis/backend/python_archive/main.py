"""
Backend Entry Point: Intelligent Fault Diagnosis in Wired Networks
Engine E1: Protocol Data Management Engine
Supports MongoDB & MongoDB Compass Integration (Default) and Relational MySQL.

Commands:
    python main.py status       # Check MongoDB connection & show live collection stats for Compass
    python main.py init         # Create/verify all 16 MongoDB collections and indexes
    python main.py seed         # Seed 7 protocols, fault rules, and test records
    python main.py test         # Run the complete 15-point test suite
    python main.py compass      # Display connection details and launch MongoDB Compass
    python main.py test-mysql   # Run relational MySQL test suite (for academic DBMS review)
"""
import sys
import os
import argparse
import json
import subprocess

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from config.mongo_db import test_mongo_connection, MONGO_URI, MONGO_DB_NAME
from scripts.init_mongo import init_mongo_collections_and_indexes
from scripts.seed_mongo import seed_mongo
from engine_integration.e1_mongo_service import MongoProtocolDataManagementService

def cmd_status():
    """Validates connectivity and displays live database status for MongoDB Compass."""
    print("================================================================")
    print(" ENGINE E1: MONGODB & MONGODB COMPASS STATUS CHECK")
    print("================================================================")
    res = test_mongo_connection()
    if res.get("success"):
        print("[SUCCESS] Connected to MongoDB Server!")
        print(f"Server Version:    {res['server_version']}")
        print(f"MongoDB Compass URI: {res['uri']}")
        print(f"Database Name:     {res['database']}")

        dash = MongoProtocolDataManagementService.get_dashboard_data()
        print("\n--- Current Data Overview in MongoDB Compass ---")
        print(f"Total Capture Files: {dash['total_capture_files']}")
        print(f"Total Log Records:   {dash['total_log_records']}")
        print(f"Active Faults:       {dash['active_faults_count']}")
        print(f"Protocol Distribution: {json.dumps(dash['protocol_distribution'], indent=2)}")
        print(f"Faults by Severity:    {json.dumps(dash['faults_by_severity'], indent=2)}")
        print("\nAll 16 collections are active and ready to view in MongoDB Compass.")
    else:
        print(f"[ERROR] MongoDB connection failed: {res.get('message')}")

def cmd_test():
    """Runs the 15-point automated database test suite for MongoDB."""
    import unittest
    from tests.test_mongo_layer import MongoDatabaseTestSuite
    suite = unittest.TestLoader().loadTestsFromTestCase(MongoDatabaseTestSuite)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)

def cmd_test_mysql():
    """Runs the 15-point relational MySQL test suite for DBMS course evaluation."""
    import unittest
    from tests.test_database_layer import DatabaseTestSuite
    suite = unittest.TestLoader().loadTestsFromTestCase(DatabaseTestSuite)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)

def cmd_compass():
    """Displays connection instructions and launches MongoDB Compass if available."""
    compass_exe = r"C:\Users\Aishwarya Vaidyamath\AppData\Local\MongoDBCompass\MongoDBCompass.exe"
    print("================================================================")
    print(" CONNECTING TO MONGODB COMPASS")
    print("================================================================")
    print("1. Open MongoDB Compass.")
    print("2. In the 'New Connection' screen, enter:")
    print("   Connection String: mongodb://127.0.0.1:27017")
    print("3. Click 'Connect'.")
    print(f"4. You will see database '{MONGO_DB_NAME}' with all 16 collections.")
    print("================================================================")
    if os.path.exists(compass_exe):
        print("Launching MongoDB Compass application...")
        try:
            subprocess.Popen([compass_exe])
            print("MongoDB Compass launched successfully!")
        except Exception as e:
            print(f"Could not automatically launch Compass: {e}")

def main():
    parser = argparse.ArgumentParser(description="E1 Protocol Data Management Engine CLI")
    parser.add_argument(
        "command",
        choices=["status", "init", "seed", "test", "compass", "test-mysql"],
        help="Action to execute"
    )
    args = parser.parse_args()

    if args.command == "status":
        cmd_status()
    elif args.command == "init":
        init_mongo_collections_and_indexes()
    elif args.command == "seed":
        seed_mongo()
    elif args.command == "test":
        cmd_test()
    elif args.command == "test-mysql":
        cmd_test_mysql()
    elif args.command == "compass":
        cmd_compass()

if __name__ == "__main__":
    if len(sys.argv) == 1:
        cmd_status()
    else:
        main()
