/**
 * Audit Routes
 * Handles audit log viewing and integrity verification
 */

const express = require('express');
const router = express.Router();
const { db, verifyAuditLogIntegrity } = require('../config/database');
const { authenticateToken, requireMFA } = require('../middleware/auth');
const { requireRole } = require('../middleware/rbac');

/**
 * GET /api/audit
 * Get all audit logs (Admin only)
 */
router.get('/',
    authenticateToken,
    requireRole('admin'),
    async (req, res) => {
        try {
            const { limit = 100, offset = 0, action, user } = req.query;

            let query = 'SELECT * FROM audit_logs';
            const params = [];
            const conditions = [];

            if (action) {
                conditions.push('action LIKE ?');
                params.push(`%${action}%`);
            }

            if (user) {
                conditions.push('username LIKE ?');
                params.push(`%${user}%`);
            }

            if (conditions.length > 0) {
                query += ' WHERE ' + conditions.join(' AND ');
            }

            query += ' ORDER BY id DESC LIMIT ? OFFSET ?';
            params.push(parseInt(limit), parseInt(offset));

            const logs = db.prepare(query).all(...params);

            const total = db.prepare('SELECT COUNT(*) as count FROM audit_logs').get();

            res.json({
                success: true,
                total: total.count,
                count: logs.length,
                limit: parseInt(limit),
                offset: parseInt(offset),
                logs
            });

        } catch (error) {
            console.error('Get audit logs error:', error);
            res.status(500).json({
                error: 'Server error',
                message: 'Failed to fetch audit logs'
            });
        }
    }
);

/**
 * GET /api/audit/verify
 * Verify the integrity of the audit log chain (Admin only)
 */
router.get('/verify',
    authenticateToken,
    requireMFA,
    requireRole('admin'),
    async (req, res) => {
        try {
            const integrity = verifyAuditLogIntegrity();

            res.json({
                success: true,
                integrity
            });

        } catch (error) {
            console.error('Verify audit logs error:', error);
            res.status(500).json({
                error: 'Server error',
                message: 'Failed to verify audit logs'
            });
        }
    }
);

/**
 * GET /api/audit/stats
 * Get audit statistics (Admin only)
 */
router.get('/stats',
    authenticateToken,
    requireRole('admin'),
    async (req, res) => {
        try {
            // Get action counts
            const actionStats = db.prepare(`
                SELECT action, COUNT(*) as count
                FROM audit_logs
                GROUP BY action
                ORDER BY count DESC
            `).all();

            // Get user activity counts
            const userStats = db.prepare(`
                SELECT username, role, COUNT(*) as count
                FROM audit_logs
                WHERE username IS NOT NULL
                GROUP BY username, role
                ORDER BY count DESC
                LIMIT 10
            `).all();

            // Get recent activity
            const recentActivity = db.prepare(`
                SELECT DATE(timestamp) as date, COUNT(*) as count
                FROM audit_logs
                GROUP BY DATE(timestamp)
                ORDER BY date DESC
                LIMIT 7
            `).all();

            // Get role distribution
            const roleStats = db.prepare(`
                SELECT role, COUNT(*) as count
                FROM audit_logs
                WHERE role IS NOT NULL
                GROUP BY role
            `).all();

            res.json({
                success: true,
                stats: {
                    actionStats,
                    userStats,
                    recentActivity,
                    roleStats
                }
            });

        } catch (error) {
            console.error('Get audit stats error:', error);
            res.status(500).json({
                error: 'Server error',
                message: 'Failed to fetch audit statistics'
            });
        }
    }
);

/**
 * GET /api/audit/user/:userId
 * Get audit logs for a specific user (Admin only)
 */
router.get('/user/:userId',
    authenticateToken,
    requireRole('admin'),
    async (req, res) => {
        try {
            const userId = req.params.userId;

            const logs = db.prepare(`
                SELECT * FROM audit_logs
                WHERE user_id = ?
                ORDER BY id DESC
            `).all(userId);

            res.json({
                success: true,
                count: logs.length,
                logs
            });

        } catch (error) {
            console.error('Get user audit logs error:', error);
            res.status(500).json({
                error: 'Server error',
                message: 'Failed to fetch user audit logs'
            });
        }
    }
);

module.exports = router;
