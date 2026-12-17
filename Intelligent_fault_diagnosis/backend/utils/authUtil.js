/**
 * Authentication & Token Utility
 * Generates and verifies HMAC-SHA256 signed session tokens with expiration.
 * No external dependencies required (uses Node.js crypto).
 */
const crypto = require('crypto');

const JWT_SECRET = process.env.JWT_SECRET || 'wired-fault-diagnosis-secure-key-2026';
const TOKEN_EXPIRY_MS = 24 * 60 * 60 * 1000; // 24 hours

function base64UrlEncode(str) {
  return Buffer.from(str)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function base64UrlDecode(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) {
    str += '=';
  }
  return Buffer.from(str, 'base64').toString('utf8');
}

function generateToken(payload) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const claims = {
    ...payload,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor((Date.now() + TOKEN_EXPIRY_MS) / 1000)
  };

  const headerB64 = base64UrlEncode(JSON.stringify(header));
  const claimsB64 = base64UrlEncode(JSON.stringify(claims));
  const dataToSign = `${headerB64}.${claimsB64}`;

  const signature = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(dataToSign)
    .digest('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');

  return `${dataToSign}.${signature}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') {
    return { valid: false, reason: 'Token missing or invalid format' };
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'Malformed token structure' };
  }

  const [headerB64, claimsB64, signature] = parts;
  const dataToSign = `${headerB64}.${claimsB64}`;

  const expectedSignature = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(dataToSign)
    .digest('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');

  if (signature !== expectedSignature) {
    return { valid: false, reason: 'Invalid signature' };
  }

  try {
    const claims = JSON.parse(base64UrlDecode(claimsB64));
    const now = Math.floor(Date.now() / 1000);

    if (claims.exp && claims.exp < now) {
      return { valid: false, reason: 'Token has expired' };
    }

    return { valid: true, payload: claims };
  } catch (err) {
    return { valid: false, reason: 'Failed to decode token payload' };
  }
}

module.exports = {
  generateToken,
  verifyToken
};
