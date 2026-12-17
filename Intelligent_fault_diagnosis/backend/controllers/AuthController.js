
/**
 * Authentication Controller
 * Engine E1: User Management & Authentication
 * Supports registration, login, and profile validation.
 */
const { User, getNextSequence } = require('../models');
const { generateToken } = require('../utils/authUtil');

const AuthController = {
  /**
   * Register a new user
   * POST /api/auth/register
   */
  async register(req, res, next) {
    try {
      const { username, email, password } = req.body;

      if (!username || !email || !password) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'VALIDATION_ERROR',
            message: 'Username, email, and password are required fields.'
          }
        });
      }

      if (typeof username !== 'string' || username.trim().length < 3) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'INVALID_USERNAME',
            message: 'Username must be at least 3 characters long.'
          }
        });
      }

      const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
      if (!emailRegex.test(email)) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'INVALID_EMAIL',
            message: 'Please provide a valid email address.'
          }
        });
      }

      if (typeof password !== 'string' || password.length < 6) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'WEAK_PASSWORD',
            message: 'Password must be at least 6 characters long.'
          }
        });
      }

      // Check if username or email already exists
      const existingUser = await User.findOne({
        $or: [
          { username: username.trim() },
          { email: email.trim().toLowerCase() }
        ]
      });

      if (existingUser) {
        const isDuplicateUsername =
          existingUser.username.toLowerCase() ===
          username.trim().toLowerCase();

        return res.status(409).json({
          success: false,
          error: {
            code: isDuplicateUsername ? 'USERNAME_TAKEN' : 'EMAIL_TAKEN',
            message: isDuplicateUsername
              ? 'Username is already registered. Please choose another.'
              : 'Email address is already in use.'
          }
        });
      }

      const userId = await getNextSequence('user_id');

      const newUser = new User({
        user_id: userId,
        username: username.trim(),
        email: email.trim().toLowerCase()
      });

      await newUser.setPassword(password);
      await newUser.save();

      const token = generateToken({
        user_id: userId,
        username: newUser.username,
        email: newUser.email
      });

      return res.status(201).json({
        success: true,
        message: 'User registered successfully.',
        data: {
          user_id: userId,
          username: newUser.username,
          email: newUser.email,
          token
        }
      });
    } catch (error) {
      next(error);
    }
  },

  /**
   * User login
   * POST /api/auth/login
   */
  async login(req, res, next) {
    try {
      const { username, email, password } = req.body;
      const identifier = username || email;

      if (!identifier || !password) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'MISSING_CREDENTIALS',
            message: 'Username/email and password are required.'
          }
        });
      }

      const user = await User.findOne({
        $or: [
          { username: identifier.trim() },
          { email: identifier.trim().toLowerCase() }
        ]
      });

      // Unregistered username/email
      if (!user) {
        return res.status(401).json({
          success: false,
          error: {
            code: 'USER_NOT_FOUND',
            message: 'Unregistered username.'
          }
        });
      }

      // Incorrect password
      const isMatch = await user.verifyPassword(password);

      if (!isMatch) {
        return res.status(401).json({
          success: false,
          error: {
            code: 'INVALID_PASSWORD',
            message: 'Invalid password.'
          }
        });
      }

      // Generate token after successful authentication
      const token = generateToken({
        user_id: user.user_id,
        username: user.username,
        email: user.email
      });

      return res.status(200).json({
        success: true,
        message: 'Authentication successful.',
        data: {
          user_id: user.user_id,
          username: user.username,
          email: user.email,
          token
        }
      });
    } catch (error) {
      next(error);
    }
  },

  /**
   * Get authenticated user profile
   * GET /api/auth/me
   */
  async me(req, res) {
    return res.status(200).json({
      success: true,
      data: req.user
    });
  }
};

module.exports = AuthController;
