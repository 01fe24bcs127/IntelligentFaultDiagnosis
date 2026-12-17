/**
 * Database Availability Guard Middleware
 * Section 0.5 Requirement:
 * If the database becomes unavailable while the app is running,
 * E1 must return a clear error (HTTP 503, code DB_UNAVAILABLE) and keep running.
 */
const { isDbConnected } = require('../config/database');

function dbCheck(req, res, next) {
  // Allow health checks to inspect raw status without being intercepted
  if (req.path === '/api/health') {
    return next();
  }

  if (!isDbConnected()) {
    return res.status(503).json({
      success: false,
      error: {
        code: 'DB_UNAVAILABLE',
        message: 'Database is currently unavailable. MongoDB Compass service is disconnected or unreachable.'
      }
    });
  }

  next();
}

module.exports = dbCheck;
