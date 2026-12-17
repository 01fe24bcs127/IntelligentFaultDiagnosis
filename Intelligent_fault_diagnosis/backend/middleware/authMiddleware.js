/**
 * Authentication Middleware
 * Validates session bearer token for protected API endpoints.
 * Section 2 Target: NFR04 (0 unauthorized access to protected features).
 */
const { verifyToken } = require('../utils/authUtil');

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      success: false,
      error: {
        code: 'UNAUTHORIZED',
        message: 'Access denied. Missing or invalid Authorization header. Expected Bearer token.'
      }
    });
  }

  const token = authHeader.split(' ')[1];
  const result = verifyToken(token);

  if (!result.valid) {
    return res.status(401).json({
      success: false,
      error: {
        code: 'INVALID_TOKEN',
        message: `Authentication failed: ${result.reason}`
      }
    });
  }

  req.user = result.payload;
  next();
}

module.exports = authMiddleware;
