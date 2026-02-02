/**
 * Authentication Routes
 * Handles registration, login, OTP verification
 */

const express = require('express');
const router = express.Router();
const { db, createAuditLog } = require('../config/database');
const crypto = require('../utils/crypto');
const { generateToken, authenticateToken, createOTP, verifyOTP } = require('../middleware/auth');

/**
 * POST /api/auth/register
 * Register a new user
 */
router.post('/register', async (req, res) => {
    try {
        const { username, password, email, role } = req.body;

        // Validate input
        if (!username || !password || !email || !role) {
            return res.status(400).json({
                error: 'Validation error',
                message: 'Username, password, email, and role are required'
            });
        }

        // Validate role
        const validRoles = ['student', 'faculty', 'admin'];
        if (!validRoles.includes(role)) {
            return res.status(400).json({
                error: 'Validation error',
                message: 'Role must be: student, faculty, or admin'
            });
        }

        // Check if username exists
        const existingUser = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
        if (existingUser) {
            return res.status(409).json({
                error: 'Conflict',
                message: 'Username already exists'
            });
        }

        // Hash password with salt (bcrypt)
        const passwordHash = await crypto.hashPassword(password);

        // Generate RSA key pair for digital signatures
        const { publicKey, privateKey } = crypto.generateRSAKeyPair();

        // Insert user
        const stmt = db.prepare(`
            INSERT INTO users (username, password_hash, email, role, public_key, private_key)
            VALUES (?, ?, ?, ?, ?, ?)
        `);

        const result = stmt.run(username, passwordHash, email, role, publicKey, privateKey);

        // Audit log
        createAuditLog({
            user_id: result.lastInsertRowid,
            username: username,
            role: role,
            action: 'USER_REGISTERED',
            target_type: 'user',
            target_id: result.lastInsertRowid,
            details: `New ${role} user registered`
        });

        res.status(201).json({
            success: true,
            message: 'Registration successful',
            user: {
                id: result.lastInsertRowid,
                username,
                email,
                role
            }
        });

    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({
            error: 'Server error',
            message: 'Failed to register user'
        });
    }
});

/**
 * POST /api/auth/login
 * Step 1: Verify username/password, send OTP
 */
router.post('/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        if (!username || !password) {
            return res.status(400).json({
                error: 'Validation error',
                message: 'Username and password are required'
            });
        }

        // Find user
        const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
        if (!user) {
            return res.status(401).json({
                error: 'Authentication failed',
                message: 'Invalid username or password'
            });
        }

        // Check if user is locked out
        if (user.lockout_until && new Date(user.lockout_until) > new Date()) {
            const minutesLeft = Math.ceil((new Date(user.lockout_until) - new Date()) / 60000);
            return res.status(403).json({
                error: 'Account Locked',
                message: `Account is temporarily locked due to multiple failed attempts. Try again in ${minutesLeft} minutes.`
            });
        }

        // Verify password
        const validPassword = await crypto.verifyPassword(password, user.password_hash);
        if (!validPassword) {
            // Increment failed attempts
            const attempts = (user.failed_attempts || 0) + 1;
            let lockoutUntil = null;

            if (attempts >= 3) {
                // Lock for 5 minutes
                lockoutUntil = new Date(Date.now() + 5 * 60000).toISOString();

                // Audit log for lockout
                createAuditLog({
                    user_id: user.id,
                    username: user.username,
                    role: user.role,
                    action: 'ACCOUNT_LOCKED',
                    target_type: 'user',
                    target_id: user.id,
                    details: 'Account locked for 5 minutes after 3 failed attempts'
                });
            }

            db.prepare('UPDATE users SET failed_attempts = ?, lockout_until = ? WHERE id = ?')
                .run(attempts, lockoutUntil, user.id);

            return res.status(401).json({
                error: 'Authentication failed',
                message: attempts >= 3
                    ? 'Too many failed attempts. Account locked for 5 minutes.'
                    : `Invalid username or password. ${3 - attempts} attempts remaining.`
            });
        }

        // Reset failed attempts on successful password verification
        db.prepare('UPDATE users SET failed_attempts = 0, lockout_until = NULL WHERE id = ?')
            .run(user.id);

        // Generate OTP for MFA
        const otp = createOTP(user.id, 'login');

        // In production, send OTP via email
        // For demo purposes, we return it in the response
        console.log(`📧 OTP for ${username}: ${otp}`);

        // Audit log
        createAuditLog({
            user_id: user.id,
            username: user.username,
            role: user.role,
            action: 'LOGIN_INITIATED',
            target_type: 'user',
            target_id: user.id,
            details: 'Password verified, OTP sent'
        });

        res.json({
            success: true,
            message: 'Password verified. Please enter OTP to complete login.',
            userId: user.id,
            username: user.username,
            email: user.email,
            otp: otp, // DEMO ONLY - remove in production!
            requireOTP: true
        });

    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({
            error: 'Server error',
            message: 'Failed to login'
        });
    }
});

/**
 * POST /api/auth/verify-otp
 * Step 2: Verify OTP, return JWT token
 */
router.post('/verify-otp', async (req, res) => {
    try {
        const { userId, otp, purpose = 'login' } = req.body;

        if (!userId || !otp) {
            return res.status(400).json({
                error: 'Validation error',
                message: 'User ID and OTP are required'
            });
        }

        // Verify OTP
        const valid = verifyOTP(userId, otp, purpose);
        if (!valid) {
            return res.status(401).json({
                error: 'Authentication failed',
                message: 'Invalid or expired OTP'
            });
        }

        // Get user details
        const user = db.prepare('SELECT id, username, email, role FROM users WHERE id = ?').get(userId);
        if (!user) {
            return res.status(404).json({
                error: 'Not found',
                message: 'User not found'
            });
        }

        // Generate JWT with MFA verified
        const token = generateToken(user, true);

        // Audit log
        createAuditLog({
            user_id: user.id,
            username: user.username,
            role: user.role,
            action: 'LOGIN_COMPLETED',
            target_type: 'user',
            target_id: user.id,
            details: 'MFA verified, session started'
        });

        res.json({
            success: true,
            message: 'Login successful',
            token: token,
            user: {
                id: user.id,
                username: user.username,
                email: user.email,
                role: user.role
            }
        });

    } catch (error) {
        console.error('OTP verification error:', error);
        res.status(500).json({
            error: 'Server error',
            message: 'Failed to verify OTP'
        });
    }
});

/**
 * GET /api/auth/me
 * Get current user info
 */
router.get('/me', authenticateToken, (req, res) => {
    const user = db.prepare('SELECT id, username, email, role, created_at FROM users WHERE id = ?').get(req.user.userId);

    if (!user) {
        return res.status(404).json({
            error: 'Not found',
            message: 'User not found'
        });
    }

    res.json({
        success: true,
        user: user,
        mfaVerified: req.user.mfaVerified
    });
});

/**
 * POST /api/auth/request-otp
 * Request a new OTP for sensitive operations
 */
router.post('/request-otp', authenticateToken, (req, res) => {
    try {
        const { purpose = 'approval' } = req.body;

        // Generate new OTP
        const otp = createOTP(req.user.userId, purpose);

        // In production, send via email
        console.log(`📧 OTP for ${req.user.username} (${purpose}): ${otp}`);

        res.json({
            success: true,
            message: `OTP sent for ${purpose}`,
            otp: otp // DEMO ONLY
        });

    } catch (error) {
        console.error('Request OTP error:', error);
        res.status(500).json({
            error: 'Server error',
            message: 'Failed to generate OTP'
        });
    }
});

module.exports = router;
