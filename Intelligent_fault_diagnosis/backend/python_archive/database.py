"""
Database Connection and Configuration Module
Engine E1: Protocol Data Management Engine
Intelligent Fault Diagnosis in Wired Networks

Provides:
- Environment-driven configuration via python-dotenv
- SQLAlchemy Engine with QueuePool connection pooling
- Connection validation & automatic reconnection (pool_pre_ping)
- Session factory and transactional context manager
- Graceful shutdown and disconnection handling
"""

import os
import logging
from contextlib import contextmanager
from typing import Generator
from dotenv import load_dotenv
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from sqlalchemy.pool import QueuePool
from sqlalchemy.exc import SQLAlchemyError, OperationalError

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("DatabaseConfig")

# Load environment variables from .env file
# Look for .env in project root or current working directory
env_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
load_dotenv(dotenv_path=env_path)

# Database Credentials & Server Settings
DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
DB_PORT = int(os.getenv("DB_PORT", "3306"))
DB_USER = os.getenv("DB_USER", "root")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
DB_NAME = os.getenv("DB_NAME", "fault_diagnosis_db")
DB_CHARSET = os.getenv("DB_CHARSET", "utf8")

# Connection Pool Settings
DB_POOL_SIZE = int(os.getenv("DB_POOL_SIZE", "10"))
DB_MAX_OVERFLOW = int(os.getenv("DB_MAX_OVERFLOW", "20"))
DB_POOL_RECYCLE = int(os.getenv("DB_POOL_RECYCLE", "3600"))  # Recycle connections every 1 hour
DB_POOL_TIMEOUT = int(os.getenv("DB_POOL_TIMEOUT", "30"))

def get_database_url(include_db: bool = True) -> str:
    """Builds the MySQL database connection URL with PyMySQL dialect."""
    pwd_part = f":{DB_PASSWORD}" if DB_PASSWORD else ""
    db_part = f"/{DB_NAME}" if include_db else ""
    return f"mysql+pymysql://{DB_USER}{pwd_part}@{DB_HOST}:{DB_PORT}{db_part}?charset={DB_CHARSET}"

# Base class for SQLAlchemy ORM models
Base = declarative_base()

# Global engine and sessionmaker instances
engine = None
SessionFactory = None

def get_engine():
    """Initializes and returns the singleton SQLAlchemy engine with connection pooling."""
    global engine
    if engine is None:
        db_url = get_database_url(include_db=True)
        logger.info(f"Creating database engine for {DB_USER}@{DB_HOST}:{DB_PORT}/{DB_NAME} (charset={DB_CHARSET})")
        engine = create_engine(
            db_url,
            poolclass=QueuePool,
            pool_size=DB_POOL_SIZE,
            max_overflow=DB_MAX_OVERFLOW,
            pool_recycle=DB_POOL_RECYCLE,
            pool_timeout=DB_POOL_TIMEOUT,
            pool_pre_ping=True,  # Validates connection liveness prior to checkout; handles reconnects
            echo=False
        )
    return engine

def get_session_factory():
    """Returns the configured sessionmaker."""
    global SessionFactory
    if SessionFactory is None:
        eng = get_engine()
        SessionFactory = sessionmaker(bind=eng, autoflush=False, autocommit=False)
    return SessionFactory

@contextmanager
def get_db_session() -> Generator[Session, None, None]:
    """
    Context manager for transactional database operations.
    Automatically commits on success or rolls back on exception.
    Always closes the session gracefully.
    """
    factory = get_session_factory()
    session: Session = factory()
    try:
        yield session
        session.commit()
    except Exception as e:
        session.rollback()
        logger.error(f"Transaction rolled back due to error: {e}")
        raise
    finally:
        session.close()

def test_connection() -> dict:
    """
    Validates database connectivity by executing a lightweight query.
    Returns a status dict containing connection details and server version.
    """
    try:
        eng = get_engine()
        with eng.connect() as conn:
            result = conn.execute(text("SELECT VERSION() AS version, DATABASE() AS current_db;"))
            row = result.fetchone()
            server_version = row[0] if row else "Unknown"
            current_db = row[1] if row else "Unknown"
            logger.info(f"Database connection verified successfully. MySQL version: {server_version}")
            return {
                "success": True,
                "server_version": server_version,
                "database": current_db,
                "host": DB_HOST,
                "port": DB_PORT,
                "user": DB_USER,
                "message": "Connected successfully to MySQL server with pooling and pre-ping validation."
            }
    except OperationalError as oe:
        logger.error(f"Operational error connecting to database: {oe}")
        return {
            "success": False,
            "error_type": "OperationalError",
            "message": str(oe)
        }
    except SQLAlchemyError as sae:
        logger.error(f"SQLAlchemy error: {sae}")
        return {
            "success": False,
            "error_type": "SQLAlchemyError",
            "message": str(sae)
        }
    except Exception as exc:
        logger.error(f"Unexpected connection error: {exc}")
        return {
            "success": False,
            "error_type": type(exc).__name__,
            "message": str(exc)
        }

def close_engine():
    """Gracefully disposes and closes all connections in the pool."""
    global engine, SessionFactory
    if engine is not None:
        logger.info("Closing database engine and draining connection pool...")
        engine.dispose()
        engine = None
        SessionFactory = None
        logger.info("Database engine gracefully disconnected.")
