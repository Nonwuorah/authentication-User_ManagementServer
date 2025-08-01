// Simple in-memory database for demo purposes
// In production, replace with MongoDB, PostgreSQL, etc.

class InMemoryDB {
  constructor() {
    this.users = new Map();
    this.blacklistedTokens = new Set();
    this.verificationTokens = new Map();
    this.refreshTokens = new Map();
  }

  // User operations
  async createUser(userData) {
    const id = Date.now().toString();
    const user = { id, ...userData, createdAt: new Date() };
    this.users.set(id, user);
    return user;
  }

  async findUserById(id) {
    return this.users.get(id) || null;
  }

  async findUserByEmail(email) {
    for (const user of this.users.values()) {
      if (user.email === email) return user;
    }
    return null;
  }

  async updateUser(id, updates) {
    const user = this.users.get(id);
    if (!user) return null;
    
    const updatedUser = { ...user, ...updates, updatedAt: new Date() };
    this.users.set(id, updatedUser);
    return updatedUser;
  }

  async deleteUser(id) {
    return this.users.delete(id);
  }

  // Token blacklist operations
  async blacklistToken(token) {
    this.blacklistedTokens.add(token);
  }

  async isTokenBlacklisted(token) {
    return this.blacklistedTokens.has(token);
  }

  // Verification token operations
  async saveVerificationToken(email, token, expiresAt) {
    this.verificationTokens.set(token, { email, expiresAt });
  }

  async getVerificationToken(token) {
    return this.verificationTokens.get(token) || null;
  }

  async deleteVerificationToken(token) {
    return this.verificationTokens.delete(token);
  }

  // Refresh token operations
  async saveRefreshToken(userId, token, expiresAt) {
    this.refreshTokens.set(token, { userId, expiresAt });
  }

  async getRefreshToken(token) {
    return this.refreshTokens.get(token) || null;
  }

  async deleteRefreshToken(token) {
    return this.refreshTokens.delete(token);
  }

  async deleteUserRefreshTokens(userId) {
    for (const [token, data] of this.refreshTokens.entries()) {
      if (data.userId === userId) {
        this.refreshTokens.delete(token);
      }
    }
  }
}

module.exports = new InMemoryDB();