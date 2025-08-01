const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const db = require('../config/database');
const jwtService = require('../utils/jwt');
const emailService = require('../config/email');

class AuthController {
  async register(req, res) {
    try {
      const { firstName, lastName, email, password, role } = req.validatedData;

      // Check if user already exists
      const existingUser = await db.findUserByEmail(email);
      if (existingUser) {
        return res.status(400).json({
          success: false,
          message: 'User with this email already exists',
        });
      }

      // Hash password
      const saltRounds = 12;
      const hashedPassword = await bcrypt.hash(password, saltRounds);

      // Generate verification token
      const verificationToken = uuidv4();
      const verificationExpiry = new Date();
      verificationExpiry.setHours(verificationExpiry.getHours() + 24); // 24 hours

      // Create user
      const userData = {
        firstName,
        lastName,
        email: email.toLowerCase(),
        password: hashedPassword,
        role: role || 'member',
        isActive: true,
        isEmailVerified: false,
        lastLogin: null,
        loginAttempts: 0,
        lockUntil: null,
      };

      const user = await db.createUser(userData);

      // Save verification token
      await db.saveVerificationToken(email.toLowerCase(), verificationToken, verificationExpiry);

      // Send verification email
      const emailSent = await emailService.sendVerificationEmail(
        email,
        verificationToken,
        `${firstName} ${lastName}`
      );

      if (!emailSent) {
        console.error('Failed to send verification email');
      }

      // Return success response (don't include sensitive data)
      const { password: _, ...userResponse } = user;

      res.status(201).json({
        success: true,
        message: 'User registered successfully. Please check your email to verify your account.',
        data: {
          user: userResponse,
          emailSent,
        },
      });
    } catch (error) {
      console.error('Registration error:', error);
      res.status(500).json({
        success: false,
        message: 'Registration failed',
        error: process.env.NODE_ENV === 'development' ? error.message : 'Internal server error',
      });
    }
  }

  async login(req, res) {
    try {
      const { email, password } = req.validatedData;

      // Find user
      const user = await db.findUserByEmail(email.toLowerCase());
      if (!user) {
        return res.status(401).json({
          success: false,
          message: 'Invalid credentials',
        });
      }

      // Check if account is locked
      if (user.lockUntil && user.lockUntil > new Date()) {
        return res.status(423).json({
          success: false,
          message: 'Account temporarily locked due to too many failed login attempts',
          lockUntil: user.lockUntil,
        });
      }

      // Check if account is active
      if (!user.isActive) {
        return res.status(401).json({
          success: false,
          message: 'Account is inactive',
        });
      }

      // Verify password
      const isPasswordValid = await bcrypt.compare(password, user.password);
      if (!isPasswordValid) {
        // Increment login attempts
        const loginAttempts = (user.loginAttempts || 0) + 1;
        const updates = { loginAttempts };

        // Lock account after 5 failed attempts
        if (loginAttempts >= 5) {
          const lockUntil = new Date();
          lockUntil.setMinutes(lockUntil.getMinutes() + 30); // Lock for 30 minutes
          updates.lockUntil = lockUntil;
        }

        await db.updateUser(user.id, updates);

        return res.status(401).json({
          success: false,
          message: 'Invalid credentials',
          attemptsRemaining: Math.max(5 - loginAttempts, 0),
        });
      }

      // Reset login attempts on successful login
      await db.updateUser(user.id, {
        loginAttempts: 0,
        lockUntil: null,
        lastLogin: new Date(),
      });

      // Generate tokens
      const payload = {
        userId: user.id,
        email: user.email,
        role: user.role,
        isEmailVerified: user.isEmailVerified,
      };

      const { accessToken, refreshToken } = jwtService.generateTokenPair(payload);

      // Save refresh token
      await jwtService.saveRefreshToken(user.id, refreshToken);

      // Return success response
      const { password: _, loginAttempts, lockUntil, ...userResponse } = user;

      res.json({
        success: true,
        message: 'Login successful',
        data: {
          user: userResponse,
          accessToken,
          refreshToken,
          tokenType: 'Bearer',
          expiresIn: process.env.JWT_EXPIRE,
        },
      });
    } catch (error) {
      console.error('Login error:', error);
      res.status(500).json({
        success: false,
        message: 'Login failed',
        error: process.env.NODE_ENV === 'development' ? error.message : 'Internal server error',
      });
    }
  }

  async refreshToken(req, res) {
    try {
      const { refreshToken } = req.validatedData;

      // Verify refresh token
      const tokenData = await jwtService.verifyRefreshToken(refreshToken);
      
      // Get user
      const user = await db.findUserById(tokenData.userId);
      if (!user || !user.isActive) {
        await db.deleteRefreshToken(refreshToken);
        return res.status(401).json({
          success: false,
          message: 'Invalid refresh token',
        });
      }

      // Generate new token pair
      const payload = {
        userId: user.id,
        email: user.email,
        role: user.role,
        isEmailVerified: user.isEmailVerified,
      };

      const { accessToken, refreshToken: newRefreshToken } = jwtService.generateTokenPair(payload);

      // Replace old refresh token with new one
      await db.deleteRefreshToken(refreshToken);
      await jwtService.saveRefreshToken(user.id, newRefreshToken);

      res.json({
        success: true,
        message: 'Token refreshed successfully',
        data: {
          accessToken,
          refreshToken: newRefreshToken,
          tokenType: 'Bearer',
          expiresIn: process.env.JWT_EXPIRE,
        },
      });
    } catch (error) {
      console.error('Token refresh error:', error);
      res.status(401).json({
        success: false,
        message: 'Token refresh failed',
        error: error.message,
      });
    }
  }

  async logout(req, res) {
    try {
      const { token } = req;
      const { refreshToken } = req.body;

      // Blacklist access token
      await jwtService.blacklistToken(token);

      // Delete refresh token if provided
      if (refreshToken) {
        await db.deleteRefreshToken(refreshToken);
      }

      res.json({
        success: true,
        message: 'Logged out successfully',
      });
    } catch (error) {
      console.error('Logout error:', error);
      res.status(500).json({
        success: false,
        message: 'Logout failed',
        error: process.env.NODE_ENV === 'development' ? error.message : 'Internal server error',
      });
    }
  }

  async logoutAll(req, res) {
    try {
      const { user, token } = req;

      // Blacklist current access token
      await jwtService.blacklistToken(token);

      // Revoke all refresh tokens for this user
      await jwtService.revokeUserTokens(user.id);

      res.json({
        success: true,
        message: 'Logged out from all devices successfully',
      });
    } catch (error) {
      console.error('Logout all error:', error);
      res.status(500).json({
        success: false,
        message: 'Logout from all devices failed',
        error: process.env.NODE_ENV === 'development' ? error.message : 'Internal server error',
      });
    }
  }
}

module.exports = new AuthController();