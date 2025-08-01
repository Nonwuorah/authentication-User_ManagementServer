const express = require('express');
const userController = require('../controllers/userController');
const { authenticate, requireEmailVerification } = require('../middleware/auth');
const { validateRequest, validationSchemas } = require('../utils/validation');
const { passwordResetLimiter, emailResendLimiter } = require('../middleware/rateLimiter');

const router = express.Router();

// Public routes
router.get('/verify-email', userController.verifyEmail);
router.post('/resend-verification', emailResendLimiter, userController.resendVerificationEmail);
router.post(
  '/forgot-password',
  passwordResetLimiter,
  validateRequest(validationSchemas.forgotPassword),
  userController.forgotPassword
);
router.post(
  '/reset-password',
  validateRequest(validationSchemas.resetPassword),
  userController.resetPassword
);

// Protected routes
router.get('/profile', authenticate, userController.getProfile);
router.put('/profile', authenticate, requireEmailVerification, userController.updateProfile);
router.post(
  '/change-password',
  authenticate,
  requireEmailVerification,
  validateRequest(validationSchemas.changePassword),
  userController.changePassword
);

module.exports = router;