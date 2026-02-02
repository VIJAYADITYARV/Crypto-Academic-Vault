/**
 * Authentication Middleware
 * JWT token verification and MFA handling
 */

const jwt = require('jsonwebtoken');
const { db } = require('../config/database');

// JWT Secret (in production, use environment variable)
const JWT_SECRET = 'secure-academic-system-jwt-secret-key-2024';
const JWT_EXPIRES_IN = '24h';

/**
 * Generate a JWT token for a user
 * @param {object} user - User object
 * @param {boolean} mfaVerified - Whether MFA has been verified
 * @returns {string} - JWT token
 */
function generateToken(user, mfaVerified = false) {
    return jwt.sign(
        {
            userId: user.id,
            username: user.username,
            role: user.role,
            mfaVerified: mfaVerified
        },
        JWT_SECRET,
        { expiresIn: JWT_EXPIRES_IN }
    );
}

/**
 * Middleware: Authenticate JWT token
 */
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN

    if (!token) {
        return res.status(401).json({
            error: 'Access denied',
            message: 'No authentication token provided'
        });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch (err) {
        return res.status(401).json({
            error: 'Invalid token',
            message: 'Token is invalid or expired'
        });
    }
}

/**
 * Middleware: Require MFA verification
 * Use this for sensitive operations
 */
function requireMFA(req, res, next) {
    if (!req.user) {
        return res.status(401).json({
            error: 'Authentication required',
            message: 'Please login first'
        });
    }

    if (!req.user.mfaVerified) {
        return res.status(403).json({
            error: 'MFA required',
            message: 'Multi-factor authentication is required for this operation'
        });
    }

    next();
}

/**
 * Verify OTP code for a user
 * @param {number} userId - User ID
 * @param {string} otpCode - OTP code to verify
 * @param {string} purpose - Purpose of OTP (login, approval, evaluation)
 * @returns {boolean} - True if valid
 */
function verifyOTP(userId, otpCode, purpose = 'login') {
    const stmt = db.prepare(`
        SELECT * FROM otps 
        WHERE user_id = ? 
        AND otp_code = ? 
        AND purpose = ?
        AND used = 0 
        AND expires_at > datetime('now')
        ORDER BY created_at DESC 
        LIMIT 1
    `);

    const otp = stmt.get(userId, otpCode, purpose);

    if (otp) {
        // Mark OTP as used
        db.prepare('UPDATE otps SET used = 1 WHERE id = ?').run(otp.id);
        return true;
    }

    return false;
}

/**
 * Create a new OTP for a user
 * @param {number} userId - User ID
 * @param {string} purpose - Purpose of OTP
 * @returns {string} - Generated OTP code
 */
function createOTP(userId, purpose = 'login') {
    const crypto = require('../utils/crypto');
    const otpCode = crypto.generateOTP();

    // OTP expires in 5 minutes
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString();

    db.prepare(`
        INSERT INTO otps (user_id, otp_code, purpose, expires_at)
        VALUES (?, ?, ?, ?)
    `).run(userId, otpCode, purpose, expiresAt);

    return otpCode;
}

module.exports = {
    JWT_SECRET,
    generateToken,
    authenticateToken,
    requireMFA,
    verifyOTP,
    createOTP
};
