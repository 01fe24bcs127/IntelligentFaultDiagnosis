"""
MongoDB Connection and Lifecycle Management
Engine E1: Protocol Data Management Engine
Intelligent Fault Diagnosis in Wired Networks

Provides:
- Connection pooling via PyMongo MongoClient
- Server ping validation and version retrieval
- Automatic reconnect and timeout handling
- Graceful client disconnection
- MongoDB Compass compatibility
"""
import os
import logging
from typing import Dict, Any, Optional
from dotenv import load_dotenv
from pymongo import MongoClient
from pymongo.database import Database
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError, PyMongoError

logger = logging.getLogger("MongoConfig")

# Load environment configuration
env_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
load_dotenv(dotenv_path=env_path)

MONGO_HOST = os.getenv("MONGO_HOST", "127.0.0.1")
MONGO_PORT = int(os.getenv("MONGO_PORT", "27017"))
MONGO_URI = os.getenv("MONGO_URI", f"mongodb://{MONGO_HOST}:{MONGO_PORT}/")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "fault_diagnosis_db")
MONGO_MAX_POOL_SIZE = int(os.getenv("MONGO_MAX_POOL_SIZE", "50"))
MONGO_MIN_POOL_SIZE = int(os.getenv("MONGO_MIN_POOL_SIZE", "5"))
MONGO_TIMEOUT_MS = int(os.getenv("MONGO_TIMEOUT_MS", "5000"))

_client: Optional[MongoClient] = None

def get_mongo_client() -> MongoClient:
    """Initializes and returns the singleton MongoClient with connection pooling."""
    global _client
    if _client is None:
        logger.info(f"Connecting to MongoDB at {MONGO_URI} (maxPoolSize={MONGO_MAX_POOL_SIZE})...")
        _client = MongoClient(
            MONGO_URI,
            maxPoolSize=MONGO_MAX_POOL_SIZE,
            minPoolSize=MONGO_MIN_POOL_SIZE,
            serverSelectionTimeoutMS=MONGO_TIMEOUT_MS,
            connect=True
        )
    return _client

def get_mongo_db() -> Database:
    """Returns the target MongoDB database instance."""
    client = get_mongo_client()
    return client[MONGO_DB_NAME]

def test_mongo_connection() -> Dict[str, Any]:
    """
    Validates connection liveness to MongoDB server using the 'ping' admin command.
    Returns server version and status details.
    """
    try:
        client = get_mongo_client()
        # Execute ping command to test end-to-end communication
        ping_res = client.admin.command('ping')
        server_info = client.server_info()
        version = server_info.get("version", "Unknown")
        logger.info(f"Successfully connected to MongoDB v{version} on {MONGO_HOST}:{MONGO_PORT}")
        return {
            "success": True,
            "server_version": version,
            "database": MONGO_DB_NAME,
            "host": MONGO_HOST,
            "port": MONGO_PORT,
            "uri": MONGO_URI,
            "ping": ping_res,
            "message": "Connected successfully to MongoDB server. Ready for MongoDB Compass connection."
        }
    except ServerSelectionTimeoutError as sste:
        logger.error(f"MongoDB server selection timeout: {sste}")
        return {
            "success": False,
            "error_type": "ServerSelectionTimeoutError",
            "message": f"Could not connect to MongoDB at {MONGO_URI}. Ensure MongoDB service is running."
        }
    except ConnectionFailure as cf:
        logger.error(f"MongoDB connection failure: {cf}")
        return {
            "success": False,
            "error_type": "ConnectionFailure",
            "message": str(cf)
        }
    except Exception as exc:
        logger.error(f"Unexpected MongoDB error: {exc}")
        return {
            "success": False,
            "error_type": type(exc).__name__,
            "message": str(exc)
        }

def close_mongo_client():
    """Gracefully closes all connections in the MongoDB client pool."""
    global _client
    if _client is not None:
        logger.info("Closing MongoDB client connection pool...")
        _client.close()
        _client = None
        logger.info("MongoDB client closed successfully.")
