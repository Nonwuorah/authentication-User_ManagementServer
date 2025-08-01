# Authentication Backend API

A comprehensive Node.js authentication backend with JWT tokens, role-based access control, email verification, and advanced security features.

## Features

- **Complete Authentication System**
  - User registration with email verification
  - Secure login with bcrypt password hashing
  - JWT access tokens with refresh token rotation
  - Token blacklisting for secure logout
  - Password reset functionality

- **Role-Based Access Control (RBAC)**
  - 5 user roles: member, vendor, logistic, community_manager, admin
  - Role hierarchy system
  - Protected routes with role authorization
  - Admin panel for user management

- **Security Features**
  - Rate limiting on all endpoints
  - Account lockout after failed login attempts
  - Email verification workflow
  - Password strength validation
  - Helmet.js security headers
  - CORS configuration

- **Email System**
  - Welcome and verification emails
  - Password reset emails
  - Configurable SMTP settings

## API Endpoints

### Authentication
- `POST /api/auth/register` - User registration
- `POST /api/auth/login` - User login
- `POST /api/auth/refresh-token` - Refresh access token
- `POST /api/auth/logout` - Logout user
- `POST /api/auth/logout-all` - Logout from all devices

### User Management
- `GET /api/users/verify-email` - Verify email address
- `POST /api/users/resend-verification` - Resend verification email
- `GET /api/users/profile` - Get user profile
- `PUT /api/users/profile` - Update user profile
- `POST /api/users/change-password` - Change password
- `POST /api/users/forgot-password` - Request password reset
- `POST /api/users/reset-password` - Reset password

### Admin Panel
- `GET /api/admin/users` - Get all users (admin only)
- `GET /api/admin/stats` - Get user statistics (community_manager+)
- `PUT /api/admin/users/:userId/role` - Update user role (admin only)

## Environment Variables

Create a `.env` file with the following variables:

```env
# Server Configuration
PORT=3000
NODE_ENV=development

# JWT Configuration
JWT_SECRET=your-super-secret-jwt-key-change-this-in-production
JWT_REFRESH_SECRET=your-super-secret-refresh-key-change-this-in-production
JWT_EXPIRE=15m
JWT_REFRESH_EXPIRE=7d

# Email Configuration
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-email@gmail.com
SMTP_PASS=your-app-password
FROM_EMAIL=noreply@yourapp.com
FROM_NAME=Your App Name

# Frontend URL
FRONTEND_URL=http://localhost:5173
```

## Role Hierarchy

1. **member** (level 1) - Basic user access
2. **vendor** (level 2) - Vendor-specific features
3. **logistic** (level 3) - Logistics management
4. **community_manager** (level 4) - Community management features
5. **admin** (level 5) - Full system access

## Usage Examples

### Register a new user
```bash
curl -X POST http://localhost:3000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "firstName": "John",
    "lastName": "Doe",
    "email": "john@example.com",
    "password": "SecurePass123!",
    "role": "member"
  }'
```

### Login
```bash
curl -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "john@example.com",
    "password": "SecurePass123!"
  }'
```

### Access protected route
```bash
curl -X GET http://localhost:3000/api/users/profile \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

## Security Considerations

- All passwords are hashed using bcrypt with 12 salt rounds
- JWT tokens are signed with secure secrets
- Rate limiting prevents brute force attacks
- Account lockout after 5 failed login attempts
- Email verification required for sensitive operations
- Token blacklisting ensures secure logout
- Input validation on all endpoints

## Development

```bash
# Install dependencies
npm install

# Start development server
npm run dev

# Start production server
npm start
```

## Database

This implementation uses an in-memory database for demonstration. In production, replace with:
- MongoDB with Mongoose
- PostgreSQL with Sequelize
- MySQL with Prisma
- Or your preferred database solution

## Email Setup

For Gmail SMTP:
1. Enable 2-factor authentication
2. Generate an app-specific password
3. Use the app password in SMTP_PASS

## License

MIT License