const express = require('express');
const cors = require('cors');
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });

const { connectDatabase, validateConnection } = require('./config/database');
const requestLogger = require('./middleware/requestLogger');
const dbCheck = require('./middleware/dbCheck');
const errorHandler = require('./middleware/errorHandler');
const apiRouter = require('./routers');
const { threadPool } = require('./services/e3/e3ThreadPool');

const app = express();
const PORT = process.env.PORT || 5000;

// Core Middleware
app.use(cors());
app.use(express.json({ limit: '25mb' }));
app.use(express.urlencoded({ extended: true, limit: '25mb' }));
app.use(requestLogger);
app.use(dbCheck);

// Health Check & Database Status Route
app.get('/api/health', async (req, res) => {
  const dbStatus = await validateConnection();
  res.json({
    status: dbStatus.success ? 'UP' : 'DOWN',
    timestamp: new Date().toISOString(),
    service: 'Wired Network Fault Diagnosis Backend (Engine E1)',
    database: dbStatus
  });
});

// Mount API Routes
app.use('/api', apiRouter);

// Centralized Error Handling Middleware
app.use(errorHandler);

// Start Server & Connect Database
async function startServer() {
  try {
    await connectDatabase();
    threadPool.setOptions({ e2Port: PORT });
    app.listen(PORT, () => {
      console.log(`================================================================`);
      console.log(` Engine E1 Backend Service is running on http://127.0.0.1:${PORT}`);
      console.log(` Connected to MongoDB Compass: mongodb://127.0.0.1:27017/fault_diagnosis_db`);
      console.log(` Health check endpoint: http://127.0.0.1:${PORT}/api/health`);
      console.log(`================================================================`);
    });
  } catch (error) {
    console.error('Fatal error during backend startup:', error);
    process.exit(1);
  }
}

if (require.main === module) {
  startServer();
}

module.exports = { app, startServer };
