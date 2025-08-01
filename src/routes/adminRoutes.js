const express = require('express');
const { authenticate, authorize, authorizeMinimumRole } = require('../middleware/auth');
const db = require('../config/database');

const router = express.Router();

// Admin only routes
router.get('/users', authenticate, authorize('admin'), async (req, res) => {
  try {
    const users = [];
    for (const user of db.users.values()) {
      const { password, loginAttempts, lockUntil, ...userResponse } = user;
      users.push(userResponse);
    }

    res.json({
      success: true,
      message: 'Users retrieved successfully',
      data: {
        users,
        total: users.length,
      },
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Failed to retrieve users',
      error: error.message,
    });
  }
});

// Community manager and above can view basic user stats
router.get('/stats', authenticate, authorizeMinimumRole('community_manager'), async (req, res) => {
  try {
    const users = Array.from(db.users.values());
    const stats = {
      total: users.length,
      verified: users.filter(u => u.isEmailVerified).length,
      active: users.filter(u => u.isActive).length,
      byRole: {
        member: users.filter(u => u.role === 'member').length,
        vendor: users.filter(u => u.role === 'vendor').length,
        logistic: users.filter(u => u.role === 'logistic').length,
        community_manager: users.filter(u => u.role === 'community_manager').length,
        admin: users.filter(u => u.role === 'admin').length,
      },
    };

    res.json({
      success: true,
      message: 'User statistics retrieved successfully',
      data: stats,
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Failed to retrieve statistics',
      error: error.message,
    });
  }
});

// Admin can update user roles
router.put('/users/:userId/role', authenticate, authorize('admin'), async (req, res) => {
  try {
    const { userId } = req.params;
    const { role } = req.body;

    const validRoles = ['member', 'vendor', 'logistic', 'community_manager', 'admin'];
    if (!validRoles.includes(role)) {
      return res.status(400).json({
        success: false,
        message: 'Invalid role',
        validRoles,
      });
    }

    const user = await db.findUserById(userId);
    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'User not found',
      });
    }

    // Prevent admin from demoting themselves
    if (user.id === req.user.id && role !== 'admin') {
      return res.status(400).json({
        success: false,
        message: 'Cannot change your own admin role',
      });
    }

    const updatedUser = await db.updateUser(userId, { role });
    const { password, loginAttempts, lockUntil, ...userResponse } = updatedUser;

    res.json({
      success: true,
      message: 'User role updated successfully',
      data: userResponse,
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Failed to update user role',
      error: error.message,
    });
  }
});

module.exports = router;