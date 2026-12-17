"""
Database Initialization Script
Creates the target database (if not exists) and generates all 16 tables with InnoDB engine, constraints, and indexes.
"""
import sys
import os
import pymysql
from sqlalchemy import text

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from config.database import (
    DB_HOST,
    DB_PORT,
    DB_USER,
    DB_PASSWORD,
    DB_NAME,
    DB_CHARSET,
    get_engine,
    logger
)
from models import Base

def create_database_if_not_exists():
    """Connects to MySQL server directly using PyMySQL to verify/create the database."""
    logger.info(f"Connecting to MySQL server at {DB_HOST}:{DB_PORT} to ensure database '{DB_NAME}' exists...")
    conn = pymysql.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASSWORD,
        charset=DB_CHARSET
    )
    try:
        with conn.cursor() as cursor:
            cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}` DEFAULT CHARACTER SET utf8 COLLATE utf8_general_ci;")
            logger.info(f"Database '{DB_NAME}' verified/created successfully.")
        conn.commit()
    finally:
        conn.close()

def recreate_tables():
    """Drops existing tables and regenerates all 16 tables with InnoDB engine and explicit indexes."""
    create_database_if_not_exists()
    engine = get_engine()
    logger.info("Dropping existing tables to re-apply InnoDB constraints...")
    with engine.connect() as conn:
        conn.execute(text("SET FOREIGN_KEY_CHECKS = 0;"))
        result = conn.execute(text("SHOW TABLES;"))
        tables = [row[0] for row in result.fetchall()]
        for t in tables:
            conn.execute(text(f"DROP TABLE IF EXISTS `{t}`;"))
        conn.execute(text("SET FOREIGN_KEY_CHECKS = 1;"))
        conn.commit()

    logger.info("Creating all 16 schema tables with InnoDB storage engine...")
    Base.metadata.create_all(bind=engine)
    logger.info("Tables created successfully.")

    # Verify tables and storage engine
    with engine.connect() as conn:
        result = conn.execute(text("SHOW TABLE STATUS;"))
        for row in result.fetchall():
            logger.info(f"Table: {row[0]}, Engine: {row[1]}, Collation: {row[14]}")
    return tables

if __name__ == "__main__":
    recreate_tables()
