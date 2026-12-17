/**
 * Database Connection & Configuration Module
 * Engine E1: Protocol Data Management Engine
 * Connects to MongoDB & MongoDB Compass (mongodb://127.0.0.1:27017/fault_diagnosis_db)
 */
const mongoose = require('mongoose');
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });

const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/';
const MONGO_DB_NAME = process.env.MONGO_DB_NAME || 'fault_diagnosis_db';
const MAX_POOL_SIZE = parseInt(process.env.MONGO_MAX_POOL_SIZE || '50', 10);
const MIN_POOL_SIZE = parseInt(process.env.MONGO_MIN_POOL_SIZE || '5', 10);
const TIMEOUT_MS = parseInt(process.env.MONGO_TIMEOUT_MS || '5000', 10);

const connectionOptions = {
  dbName: MONGO_DB_NAME,
  maxPoolSize: MAX_POOL_SIZE,
  minPoolSize: MIN_POOL_SIZE,
  serverSelectionTimeoutMS: TIMEOUT_MS,
  socketTimeoutMS: 45000,
  autoIndex: true
};

let isConnected = false;

// Connection Event Handlers
mongoose.connection.on('connected', () => {
  isConnected = true;
  console.log(`[MongoDB] Connected successfully to database: '${MONGO_DB_NAME}' via ${MONGO_URI}`);
});

mongoose.connection.on('error', (err) => {
  isConnected = false;
  console.error(`[MongoDB] Connection error:`, err.message);
});

mongoose.connection.on('disconnected', () => {
  isConnected = false;
  console.warn(`[MongoDB] Disconnected from server.`);
});

mongoose.connection.on('reconnected', () => {
  isConnected = true;
  console.log(`[MongoDB] Reconnection established.`);
});

/**
 * Establishes Mongoose database connection with pooling.
 */
async function connectDatabase() {
  if (mongoose.connection.readyState === 1) {
    return mongoose.connection;
  }
  try {
    console.log(`[MongoDB] Connecting to ${MONGO_URI}${MONGO_DB_NAME}...`);
    await mongoose.connect(MONGO_URI, connectionOptions);
    return mongoose.connection;
  } catch (error) {
    console.error(`[MongoDB] Failed to connect:`, error.message);
    throw error;
  }
}

/**
 * Validates connection liveness by sending a ping command.
 */
async function validateConnection() {
  try {
    const conn = await connectDatabase();
    const admin = conn.db.admin();
    const pingResult = await admin.ping();
    const serverInfo = await admin.serverInfo();
    return {
      success: true,
      serverVersion: serverInfo.version,
      database: MONGO_DB_NAME,
      host: mongoose.connection.host,
      port: mongoose.connection.port,
      ping: pingResult,
      message: 'MongoDB connection validated successfully. Ready for MongoDB Compass.'
    };
  } catch (error) {
    return {
      success: false,
      message: error.message
    };
  }
}

/**
 * Gracefully terminates the Mongoose connection pool.
 */
async function closeConnection() {
  if (mongoose.connection.readyState !== 0) {
    console.log(`[MongoDB] Closing database connection pool...`);
    await mongoose.connection.close();
    isConnected = false;
    console.log(`[MongoDB] Connection pool closed gracefully.`);
  }
}

// Graceful process exit cleanup
process.on('SIGINT', async () => {
  await closeConnection();
  process.exit(0);
});

process.on('SIGTERM', async () => {
  await closeConnection();
  process.exit(0);
});

/**
 * Returns true if the database connection is currently active and ready.
 */
function isDbConnected() {
  return mongoose.connection.readyState === 1;
}

module.exports = {
  mongoose,
  connectDatabase,
  validateConnection,
  closeConnection,
  isDbConnected,
  MONGO_URI,
  MONGO_DB_NAME
};

