/**
 * Role-Based Access Control (RBAC) Middleware
 * Enforces permission matrix for all roles
 */

/**
 * Access Control Matrix
 * Defines what each role can do
 */
const PERMISSIONS = {
    student: {
        canViewApprovedProblems: true,
        canSubmitSolutions: true,
        canCreateProblems: false,
        canApproveProblems: false,
        canEvaluateSubmissions: false,
        canViewSubmissions: false, // Only their own
        canViewAuditLogs: false
    },
    faculty: {
        canViewApprovedProblems: true,
        canSubmitSolutions: false,
        canCreateProblems: true,
        canApproveProblems: false,
        canEvaluateSubmissions: true,
        canViewSubmissions: true,
        canViewAuditLogs: false
    },
    admin: {
        canViewApprovedProblems: true,
        canSubmitSolutions: false,
        canCreateProblems: false,
        canApproveProblems: true,
        canEvaluateSubmissions: false,
        canViewSubmissions: true,
        canViewAuditLogs: true
    }
};

/**
 * Middleware factory: Check if user has specific permission
 * @param {string} permission - Permission name from PERMISSIONS
 * @returns {function} - Express middleware
 */
function requirePermission(permission) {
    return (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({
                error: 'Authentication required',
                message: 'Please login to access this resource'
            });
        }

        const userRole = req.user.role;
        const rolePermissions = PERMISSIONS[userRole];

        if (!rolePermissions) {
            return res.status(403).json({
                error: 'Forbidden',
                message: 'Invalid role'
            });
        }

        if (!rolePermissions[permission]) {
            return res.status(403).json({
                error: 'Forbidden',
                message: `Access denied. Your role (${userRole}) does not have permission: ${permission}`
            });
        }

        next();
    };
}

/**
 * Middleware factory: Require specific roles
 * @param {string[]} allowedRoles - Array of allowed roles
 * @returns {function} - Express middleware
 */
function requireRole(...allowedRoles) {
    return (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({
                error: 'Authentication required',
                message: 'Please login to access this resource'
            });
        }

        if (!allowedRoles.includes(req.user.role)) {
            return res.status(403).json({
                error: 'Forbidden',
                message: `Access denied. Required role: ${allowedRoles.join(' or ')}. Your role: ${req.user.role}`
            });
        }

        next();
    };
}

/**
 * Check if a faculty can approve a problem
 * Faculty cannot approve their own problems
 */
function cannotApproveOwnProblem(req, res, next) {
    const { db } = require('../config/database');
    const problemId = req.params.id;

    const problem = db.prepare('SELECT created_by FROM problems WHERE id = ?').get(problemId);

    if (problem && problem.created_by === req.user.userId) {
        return res.status(403).json({
            error: 'Forbidden',
            message: 'You cannot approve your own problem'
        });
    }

    next();
}

module.exports = {
    PERMISSIONS,
    requirePermission,
    requireRole,
    cannotApproveOwnProblem
};
