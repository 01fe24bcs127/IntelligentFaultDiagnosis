const { BaseException } = require('../exceptions');

function errorHandler(err, req, res, next) {
  // Custom application exception
  if (err instanceof BaseException) {
    return res.status(err.statusCode).json({
      success: false,
      error: {
        code: err.name || 'APPLICATION_ERROR',
        message: err.message,
        details: err.details
      }
    });
  }

  // Mongoose duplicate key error (11000)
  if (err.code === 11000) {
    return res.status(409).json({
      success: false,
      error: {
        code: 'DUPLICATE_KEY_ERROR',
        message: 'A resource with this unique key already exists.',
        details: err.keyValue
      }
    });
  }

  // Mongoose schema validation error
  if (err.name === 'ValidationError') {
    return res.status(400).json({
      success: false,
      error: {
        code: 'VALIDATION_ERROR',
        message: err.message,
        details: err.errors
      }
    });
  }

  // Generic unhandled exception
  console.error('[UnhandledError]', err);
  return res.status(500).json({
    success: false,
    error: {
      code: 'INTERNAL_SERVER_ERROR',
      message: err.message || 'An unexpected internal server error occurred.'
    }
  });
}

module.exports = errorHandler;
