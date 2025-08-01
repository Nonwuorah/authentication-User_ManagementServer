const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const db = require('../config/database');
const emailService = require('../config/email');

class UserController {
  async verifyEmail(req, res) {
    try {
      const { token } = req.query;

      if (!token) {
        return res.status(400).json({
          success: false,
          message: 'Verification token is required',
        });
      }

      // Get verification token data
      const tokenData = await db.getVerificationToken(token);
      if (!tokenData) {
        return res.status(400).json({
          success: false,
          message: 'Invalid or expired verification token',
        });
      }

      // Check if token is expired
      if (new Date() > tokenData.expiresAt) {
        await db.deleteVerificationToken(token);
        return res.status(400).json({
          success: false,
          message: 'Verification token has expired',
        });
      }

      // Find user by email
      const user = await db.findUserByEmail(tokenData.email);
      if (!user) {
        await db.deleteVerificationToken(token);
        return res.status(404).json({
          success: false,
          message: 'User not found',
        });
      }

      // Check if already verified
      if (user.isEmailVerified) {
        await db.deleteVerificationToken(token);
        return res.status(400).json({
          success: false,
          message: 'Email is already verified',
        });
      }

      // Update user verification status
      await db.updateUser(user.id, {
        isEmailVerified: true,
        emailVerifiedAt: new Date(),
      });

      // Delete verification token
      await db.deleteVerificationToken(token);

      res.json({
        success: true,
        message: 'Email verified successfully',
      });
    } catch (error) {
      console.error('Email verification error:', error);
      res.status(500).json({
        success: false,
        message: 'Email verification failed',
        error: process.env.NODE_ENV === 'development' ? error.message : 'Internal server error',
      });
    }
  }

  async resendVerificationEmail(req, res) {
    try {
      const { email } = req.body;

      if (!email) {
        return res.status(400).json({
          success: false,
          message: 'Email is required',
        });
      }

      // Find user
      const user = await db.findUserByEmail(email.toLowerCase());
      if (!user) {
        // Don't reveal if user exists or not
        return res.json({
          success: true,
          message: 'If the email exists in our system, a verification email has been sent',
        });
      }

      // Check if already verified
      if (user.isEmailVerified) {
        return res.status(400).json({
          success: false,
          message: 'Email is already verified',
        });
      }

      // Generate new verification token
      const verificationToken = uuidv4();
      const verificationExpiry = new Date();
      verificationExpiry.setHours(verificationExpiry.getHours() + 24);

      // Save verification token
      await db.saveVerificationToken(email.toLowerCase(), verificationToken, verificationExpiry);

      // Send verification email
      const emailSent = await emailService.sendVerificationEmail(
        email,
        verificationToken,
        `${user.firstName} ${user.lastName}`
      );

      res.json({
        success: true,
        message: 'Verification email sent successfully',
        emailSent,
      });
    } catch (error) {
      console.error('Resend verification email error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to resend verification email',
        error: process.env.NODE_ENV === 'development' ? error.message : 'Internal server error',
      });
    }
  }

  async getProfile(req, res) {
    try {
      const { user } = req;
      
      // Remove sensitive information
      const { password, loginAttempts, lockUntil, ...userProfile } = user;

      res.json({
        success: true,
        message: 'Profile retrieved successfully',
        data: userProfile,
      });
    } catch (error) {
      console.error('Get profile error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to retrieve profile',
        error: process.env.NODE_ENV === 'development' ? error.message : 'Internal server error',
      });
    }
  }

  async updateProfile(req, res) {
    try {
      const { user } = req;
      const { firstName, lastName } = req.body;

      // Validate input
      if (!firstName || !lastName) {
        return res.status(400).json({
          success: false,
          message: 'First name and last name are required',
        });
      }

      // Update user
      const updatedUser = await db.updateUser(user.id, {
        firstName: firstName.trim(),
        lastName: lastName.trim(),
      });

      // Remove sensitive information
      const { password, loginAttempts, lockUntil, ...userProfile } = updatedUser;

      res.json({
        success: true,
        message: 'Profile updated successfully',
        data: userProfile,
      });
    } catch (error) {
      console.error('Update profile error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to update profile',
        error: process.env.NODE_ENV === 'development' ? error.message : 'Internal server error',
      });
    }
  }

  async changePassword(req, res) {
    try {
      const { user } = req;
      const { currentPassword, newPassword } = req.validatedData;

      // Verify current password
      const isCurrentPasswordValid = await bcrypt.compare(currentPassword, user.password);
      if (!isCurrentPasswordValid) {
        return res.status(400).json({
          success: false,
          message: 'Current password is incorrect',
        });
      }

      // Check if new password is different from current
      const isSamePassword = await bcrypt.compare(newPassword, user.password);
      if (isSamePassword) {
        return res.status(400).json({
          success: false,
          message: 'New password must be different from current password',
        });
      }

      // Hash new password
      const saltRounds = 12;
      const hashedNewPassword = await bcrypt.hash(newPassword, saltRounds);

      // Update password
      await db.updateUser(user.id, {
        password: hashedNewPassword,
        passwordChangedAt: new Date(),
      });

      res.json({
        success: true,
        message: 'Password changed successfully',
      });
    } catch (error) {
      console.error('Change password error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to change password',
        error: process.env.NODE_ENV === 'development' ? error.message : 'Internal server error',
      });
    }
  }

  async forgotPassword(req, res) {
    try {
      const { email } = req.validatedData;

      // Find user (don't reveal if user exists)
      const user = await db.findUserByEmail(email.toLowerCase());
      
      if (user && user.isActive) {
        // Generate reset token
        const resetToken = uuidv4();
        const resetExpiry = new Date();
        resetExpiry.setHours(resetExpiry.getHours() + 1); // 1 hour expiry

        // Save reset token (reuse verification token storage)
        await db.saveVerificationToken(email.toLowerCase(), resetToken, resetExpiry);

        // Send reset email
        await emailService.sendPasswordResetEmail(
          email,
          resetToken,
          `${user.firstName} ${user.lastName}`
        );
      }

      // Always return success to prevent email enumeration
      res.json({
        success: true,
        message: 'If the email exists in our system, a password reset link has been sent',
      });
    } catch (error) {
      console.error('Forgot password error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to process password reset request',
        error: process.env.NODE_ENV === 'development' ? error.message : 'Internal server error',
      });
    }
  }

  async resetPassword(req, res) {
    try {
      const { token, newPassword } = req.validatedData;

      // Get reset token data
      const tokenData = await db.getVerificationToken(token);
      if (!tokenData) {
        return res.status(400).json({
          success: false,
          message: 'Invalid or expired reset token',
        });
      }

      // Check if token is expired
      if (new Date() > tokenData.expiresAt) {
        await db.deleteVerificationToken(token);
        return res.status(400).json({
          success: false,
          message: 'Reset token has expired',
        });
      }

      // Find user
      const user = await db.findUserByEmail(tokenData.email);
      if (!user || !user.isActive) {
        await db.deleteVerificationToken(token);
        return res.status(404).json({
          success: false,
          message: 'User not found or inactive',
        });
      }

      // Check if new password is different from current
      const isSamePassword = await bcrypt.compare(newPassword, user.password);
      if (isSamePassword) {
        return res.status(400).json({
          success: false,
          message: 'New password must be different from current password',
        });
      }

      // Hash new password
      const saltRounds = 12;
      const hashedNewPassword = await bcrypt.hash(newPassword, saltRounds);

      // Update password
      await db.updateUser(user.id, {
        password: hashedNewPassword,
        passwordChangedAt: new Date(),
        loginAttempts: 0,
        lockUntil: null,
      });

      // Delete reset token
      await db.deleteVerificationToken(token);

      // Revoke all existing tokens for security
      await jwtService.revokeUserTokens(user.id);

      res.json({
        success: true,
        message: 'Password reset successfully',
      });
    } catch (error) {
      console.error('Reset password error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to reset password',
        error: process.env.NODE_ENV === 'development' ? error.message : 'Internal server error',
      });
    }
  }
}

module.exports = new UserController();