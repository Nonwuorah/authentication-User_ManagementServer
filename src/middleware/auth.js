const jwtService = require('../utils/jwt');
const db = require('../config/database');

const authenticate = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({
        success: false,
        message: 'Access token required',
      });
    }

    const token = authHeader.substring(7);

    // Check if token is blacklisted
    const isBlacklisted = await jwtService.isTokenBlacklisted(token);
    if (isBlacklisted) {
      return res.status(401).json({
        success: false,
        message: 'Token has been revoked',
      });
    }

    // Verify token
    const decoded = jwtService.verifyAccessToken(token);
    
    // Get user from database
    const user = await db.findUserById(decoded.userId);
    if (!user) {
      return res.status(401).json({
        success: false,
        message: 'User not found',
      });
    }

    // Check if user is active
    if (!user.isActive) {
      return res.status(401).json({
        success: false,
        message: 'Account is inactive',
      });
    }

    // Attach user to request
    req.user = user;
    req.token = token;
    next();
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: 'Invalid or expired token',
      error: error.message,
    });
  }
};

const requireEmailVerification = (req, res, next) => {
  try {
    if (!req.user.isEmailVerified) {
      return res.status(403).json({
        success: false,
        message: 'Please verify your email address to access this resource',
      });
    }
    next();
  } catch (error) {
    return res.status(500).json({
      success: false,
      message: 'Email verification check failed',
      error: error.message,
    });
  }
};

const authorize = (...roles) => {
  return (req, res, next) => {
    try {
      if (!req.user) {
        return res.status(401).json({
          success: false,
          message: 'Authentication required',
        });
      }

      if (!roles.includes(req.user.role)) {
        return res.status(403).json({
          success: false,
          message: 'Insufficient permissions',
          requiredRoles: roles,
          userRole: req.user.role,
        });
      }

      next();
    } catch (error) {
      return res.status(500).json({
        success: false,
        message: 'Authorization check failed',
        error: error.message,
      });
    }
  };
};

// Role hierarchy helper
const getRoleHierarchy = () => {
  return {
    admin: 5,
    community_manager: 4,
    logistic: 3,
    vendor: 2,
    member: 1,
  };
};

const authorizeMinimumRole = (minimumRole) => {
  return (req, res, next) => {
    try {
      if (!req.user) {
        return res.status(401).json({
          success: false,
          message: 'Authentication required',
        });
      }

      const hierarchy = getRoleHierarchy();
      const userRoleLevel = hierarchy[req.user.role] || 0;
      const minimumRoleLevel = hierarchy[minimumRole] || 0;

      if (userRoleLevel < minimumRoleLevel) {
        return res.status(403).json({
          success: false,
          message: 'Insufficient permissions',
          minimumRole,
          userRole: req.user.role,
        });
      }

      next();
    } catch (error) {
      return res.status(500).json({
        success: false,
        message: 'Authorization check failed',
        error: error.message,
      });
    }
  };
};

module.exports = {
  authenticate,
  requireEmailVerification,
  authorize,
  authorizeMinimumRole,
  getRoleHierarchy,
};