const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const db = require('../config/database');

class JWTService {
  generateAccessToken(payload) {
    return jwt.sign(payload, process.env.JWT_SECRET, {
      expiresIn: process.env.JWT_EXPIRE,
    });
  }

  generateRefreshToken() {
    return uuidv4();
  }

  verifyAccessToken(token) {
    try {
      return jwt.verify(token, process.env.JWT_SECRET);
    } catch (error) {
      throw new Error('Invalid or expired token');
    }
  }

  async saveRefreshToken(userId, refreshToken) {
    try {
      const expiresAt = new Date();
      expiresAt.setDate(expiresAt.getDate() + 7); // 7 days expiry
      
      await db.saveRefreshToken(userId, refreshToken, expiresAt);
      return true;
    } catch (error) {
      throw new Error('Failed to save refresh token');
    }
  }

  async verifyRefreshToken(refreshToken) {
    try {
      const tokenData = await db.getRefreshToken(refreshToken);
      
      if (!tokenData) {
        throw new Error('Invalid refresh token');
      }

      if (new Date() > tokenData.expiresAt) {
        await db.deleteRefreshToken(refreshToken);
        throw new Error('Refresh token expired');
      }

      return tokenData;
    } catch (error) {
      throw new Error(error.message || 'Invalid refresh token');
    }
  }

  async blacklistToken(token) {
    try {
      await db.blacklistToken(token);
      return true;
    } catch (error) {
      throw new Error('Failed to blacklist token');
    }
  }

  async isTokenBlacklisted(token) {
    try {
      return await db.isTokenBlacklisted(token);
    } catch (error) {
      return false;
    }
  }

  async revokeUserTokens(userId) {
    try {
      await db.deleteUserRefreshTokens(userId);
      return true;
    } catch (error) {
      throw new Error('Failed to revoke user tokens');
    }
  }

  generateTokenPair(payload) {
    const accessToken = this.generateAccessToken(payload);
    const refreshToken = this.generateRefreshToken();
    
    return { accessToken, refreshToken };
  }
}

module.exports = new JWTService();