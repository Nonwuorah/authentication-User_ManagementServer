const express = require('express');
const authController = require('../controllers/authController');
const { authenticate } = require('../middleware/auth');
const { validateRequest, validationSchemas } = require('../utils/validation');
const { authLimiter } = require('../middleware/rateLimiter');

const router = express.Router();

// Public routes
router.post(
  '/register',
  authLimiter,
  validateRequest(validationSchemas.register),
  authController.register
);

router.post(
  '/login',
  authLimiter,
  validateRequest(validationSchemas.login),
  authController.login
);

router.post(
  '/refresh-token',
  validateRequest(validationSchemas.refreshToken),
  authController.refreshToken
);

// Protected routes
router.post('/logout', authenticate, authController.logout);
router.post('/logout-all', authenticate, authController.logoutAll);

module.exports = router;