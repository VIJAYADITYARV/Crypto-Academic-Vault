/**
 * Problems Routes
 * Handles problem creation, approval, viewing
 */

const express = require('express');
const router = express.Router();
const { db, createAuditLog } = require('../config/database');
const crypto = require('../utils/crypto');
const { authenticateToken, requireMFA, createOTP, verifyOTP } = require('../middleware/auth');
const { requirePermission, requireRole, cannotApproveOwnProblem } = require('../middleware/rbac');

/**
 * POST /api/problems
 * Create a new problem (Faculty only)
 * - Content is hashed (SHA-256) and encrypted (AES)
 * - AES key is encrypted with admin's public key
 */
router.post('/',
    authenticateToken,
    requireMFA,
    requirePermission('canCreateProblems'),
    async (req, res) => {
        try {
            const { title, content } = req.body;

            if (!title || !content) {
                return res.status(400).json({
                    error: 'Validation error',
                    message: 'Title and content are required'
                });
            }

            // Get creator's info
            const creator = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.userId);

            // 1. Hash the content (SHA-256 for integrity)
            const contentHash = crypto.sha256Hash(content);

            // 2. Generate AES key for this problem
            const aesKey = crypto.generateAESKey();

            // 3. Encrypt content with AES
            const { iv, encrypted } = crypto.encryptAES(content, aesKey);

            // 4. Encrypt AES key with admin's public key (for secure key exchange)
            // Get an admin's public key
            const admin = db.prepare("SELECT public_key FROM users WHERE role = 'admin' LIMIT 1").get();

            let aesKeyEncrypted;
            if (admin) {
                aesKeyEncrypted = crypto.encryptRSA(aesKey, admin.public_key);
            } else {
                // If no admin exists yet, store key encrypted with creator's key
                aesKeyEncrypted = crypto.encryptRSA(aesKey, creator.public_key);
            }

            // 5. Insert problem
            const stmt = db.prepare(`
                INSERT INTO problems (title, content_encrypted, content_iv, content_hash, aes_key_encrypted, created_by, status)
                VALUES (?, ?, ?, ?, ?, ?, 'pending')
            `);

            const result = stmt.run(title, encrypted, iv, contentHash, aesKeyEncrypted, req.user.userId);

            // Audit log
            createAuditLog({
                user_id: req.user.userId,
                username: req.user.username,
                role: req.user.role,
                action: 'PROBLEM_CREATED',
                target_type: 'problem',
                target_id: result.lastInsertRowid,
                details: `Problem "${title}" created with SHA-256 hash and AES encryption`
            });

            res.status(201).json({
                success: true,
                message: 'Problem created successfully',
                problem: {
                    id: result.lastInsertRowid,
                    title,
                    status: 'pending',
                    contentHash,
                    encrypted: true,
                    createdAt: new Date().toISOString()
                }
            });

        } catch (error) {
            console.error('Create problem error:', error);
            res.status(500).json({
                error: 'Server error',
                message: 'Failed to create problem'
            });
        }
    }
);

/**
 * GET /api/problems
 * List problems based on role
 * - Students see only approved problems
 * - Faculty see their own problems + approved
 * - Admin sees all problems
 */
router.get('/', authenticateToken, async (req, res) => {
    try {
        let problems;
        const role = req.user.role;

        console.log(`📋 Fetching problems for role: ${role}, userId: ${req.user.userId}`);

        if (role === 'student') {
            // Students see only approved problems
            problems = db.prepare(`
                SELECT p.id, p.title, p.status, p.created_at, u.username as created_by_name
                FROM problems p
                JOIN users u ON p.created_by = u.id
                WHERE p.status = 'approved'
                ORDER BY p.created_at DESC
            `).all();
        } else if (role === 'faculty') {
            // Faculty see their own + approved problems
            problems = db.prepare(`
                SELECT p.id, p.title, p.status, p.created_at, u.username as created_by_name,
                       CASE WHEN p.created_by = ? THEN 1 ELSE 0 END as is_owner
                FROM problems p
                JOIN users u ON p.created_by = u.id
                WHERE p.status = 'approved' OR p.created_by = ?
                ORDER BY p.created_at DESC
            `).all(req.user.userId, req.user.userId);
        } else if (role === 'admin') {
            // Admin sees all problems
            problems = db.prepare(`
                SELECT p.id, p.title, p.status, p.created_at, p.approved_at,
                       u.username as created_by_name,
                       a.username as approved_by_name
                FROM problems p
                JOIN users u ON p.created_by = u.id
                LEFT JOIN users a ON p.approved_by = a.id
                ORDER BY p.created_at DESC
            `).all();
        }

        console.log(`📋 Found ${problems?.length || 0} problems:`, JSON.stringify(problems));

        res.json({
            success: true,
            count: problems?.length || 0,
            problems: problems || []
        });

    } catch (error) {
        console.error('List problems error:', error);
        res.status(500).json({
            error: 'Server error',
            message: 'Failed to fetch problems'
        });
    }
});


/**
 * GET /api/problems/:id
 * Get problem details
 */
router.get('/:id', authenticateToken, async (req, res) => {
    try {
        const problemId = req.params.id;

        const problem = db.prepare(`
            SELECT p.*, u.username as created_by_name, a.username as approved_by_name
            FROM problems p
            JOIN users u ON p.created_by = u.id
            LEFT JOIN users a ON p.approved_by = a.id
            WHERE p.id = ?
        `).get(problemId);

        if (!problem) {
            return res.status(404).json({
                error: 'Not found',
                message: 'Problem not found'
            });
        }

        // Students can only view approved problems
        if (req.user.role === 'student' && problem.status !== 'approved') {
            return res.status(403).json({
                error: 'Forbidden',
                message: 'You can only view approved problems'
            });
        }

        // Decrypt content for authorized users
        let decryptedContent = null;

        // Get the user who can decrypt
        const currentUser = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.userId);

        try {
            // Try to decrypt with admin key or creator's key
            if (req.user.role === 'admin' || problem.created_by === req.user.userId) {
                const aesKey = crypto.decryptRSA(problem.aes_key_encrypted, currentUser.private_key);
                decryptedContent = crypto.decryptAES(problem.content_encrypted, problem.content_iv, aesKey);

                // Verify integrity
                const computedHash = crypto.sha256Hash(decryptedContent);
                if (computedHash !== problem.content_hash) {
                    console.warn('⚠️ Content integrity check failed for problem', problemId);
                }
            } else if (problem.status === 'approved') {
                // For approved problems, allow faculty/students to see decrypted content
                // In real system, re-encrypt with user's key upon approval
                // For demo, we'll get the creator's key
                // For approved problems, we need to decrypt the AES key
                // Try Admin's Private Key first (Correct Secure Way)
                const admin = db.prepare("SELECT private_key FROM users WHERE role = 'admin' LIMIT 1").get();
                if (admin) {
                    try {
                        console.log(`[DEBUG] Attempting decryption with Admin Key for problem ${problem.id}`);
                        const aesKey = crypto.decryptRSA(problem.aes_key_encrypted, admin.private_key);
                        decryptedContent = crypto.decryptAES(problem.content_encrypted, problem.content_iv, aesKey);
                        console.log(`[DEBUG] Admin decryption successful`);
                    } catch (keyError) {
                        console.log(`[DEBUG] Admin decryption failed: ${keyError.message}. Trying Fallback...`);
                        // Fallback: If legacy data was encrypted with Creator's key
                        const creator = db.prepare('SELECT private_key FROM users WHERE id = ?').get(problem.created_by);
                        if (creator) {
                            try {
                                const aesKey = crypto.decryptRSA(problem.aes_key_encrypted, creator.private_key);
                                decryptedContent = crypto.decryptAES(problem.content_encrypted, problem.content_iv, aesKey);
                                console.log(`[DEBUG] Creator fallback decryption successful`);
                            } catch (fallbackError) {
                                console.log(`[DEBUG] Creator fallback failed: ${fallbackError.message}`);
                            }
                        } else {
                            console.log(`[DEBUG] Creator not found for fallback`);
                        }
                    }
                }
            }
        } catch (e) {
            console.log('Could not decrypt content:', e.message);
        }

        res.json({
            success: true,
            problem: {
                id: problem.id,
                title: problem.title,
                content: decryptedContent,
                contentHash: problem.content_hash,
                status: problem.status,
                createdBy: problem.created_by_name,
                approvedBy: problem.approved_by_name,
                approvalSignature: problem.approval_signature,
                createdAt: problem.created_at,
                approvedAt: problem.approved_at
            }
        });

    } catch (error) {
        console.error('Get problem error:', error);
        res.status(500).json({
            error: 'Server error',
            message: 'Failed to fetch problem'
        });
    }
});

/**
 * POST /api/problems/:id/approve
 * Approve a problem (Admin only)
 * - Requires MFA
 * - Creates digital signature of approval
 */
router.post('/:id/approve',
    authenticateToken,
    requireMFA,
    requireRole('admin'),
    cannotApproveOwnProblem,
    async (req, res) => {
        try {
            const problemId = req.params.id;
            const { otp } = req.body;

            // Additional OTP verification for approval
            if (otp) {
                const valid = verifyOTP(req.user.userId, otp, 'approval');
                if (!valid) {
                    return res.status(401).json({
                        error: 'MFA failed',
                        message: 'Invalid OTP for approval'
                    });
                }
            }

            const problem = db.prepare('SELECT * FROM problems WHERE id = ?').get(problemId);

            if (!problem) {
                return res.status(404).json({
                    error: 'Not found',
                    message: 'Problem not found'
                });
            }

            if (problem.status !== 'pending') {
                return res.status(400).json({
                    error: 'Invalid state',
                    message: `Problem is already ${problem.status}`
                });
            }

            // Get admin's private key for signing
            const admin = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.userId);

            // Create approval data
            const approvalData = JSON.stringify({
                problemId: problemId,
                contentHash: problem.content_hash,
                approvedBy: req.user.userId,
                approvedAt: new Date().toISOString()
            });

            // Sign the approval with RSA private key
            const signature = crypto.signData(approvalData, admin.private_key);

            // Update problem
            db.prepare(`
                UPDATE problems 
                SET status = 'approved', 
                    approval_signature = ?,
                    approval_data = ?,
                    approved_by = ?,
                    approved_at = datetime('now')
                WHERE id = ?
            `).run(signature, approvalData, req.user.userId, problemId);

            // Audit log
            createAuditLog({
                user_id: req.user.userId,
                username: req.user.username,
                role: req.user.role,
                action: 'PROBLEM_APPROVED',
                target_type: 'problem',
                target_id: problemId,
                details: `Problem approved with RSA digital signature (Base64 encoded)`
            });

            res.json({
                success: true,
                message: 'Problem approved successfully',
                approval: {
                    problemId,
                    status: 'approved',
                    signature: signature,
                    signedBy: req.user.username,
                    signedAt: new Date().toISOString()
                }
            });

        } catch (error) {
            console.error('Approve problem error:', error);
            res.status(500).json({
                error: 'Server error',
                message: 'Failed to approve problem'
            });
        }
    }
);

/**
 * POST /api/problems/:id/reject
 * Reject a problem (Admin only)
 */
router.post('/:id/reject',
    authenticateToken,
    requireMFA,
    requireRole('admin'),
    async (req, res) => {
        try {
            const problemId = req.params.id;
            const { reason } = req.body;

            const problem = db.prepare('SELECT * FROM problems WHERE id = ?').get(problemId);

            if (!problem) {
                return res.status(404).json({
                    error: 'Not found',
                    message: 'Problem not found'
                });
            }

            if (problem.status !== 'pending') {
                return res.status(400).json({
                    error: 'Invalid state',
                    message: `Problem is already ${problem.status}`
                });
            }

            // Update problem
            db.prepare(`
                UPDATE problems 
                SET status = 'rejected',
                    rejection_reason = ?
                WHERE id = ?
            `).run(reason || 'No reason provided', problemId);

            // Audit log
            createAuditLog({
                user_id: req.user.userId,
                username: req.user.username,
                role: req.user.role,
                action: 'PROBLEM_REJECTED',
                target_type: 'problem',
                target_id: problemId,
                details: `Problem rejected: ${reason || 'No reason provided'}`
            });

            res.json({
                success: true,
                message: 'Problem rejected',
                problemId,
                status: 'rejected'
            });

        } catch (error) {
            console.error('Reject problem error:', error);
            res.status(500).json({
                error: 'Server error',
                message: 'Failed to reject problem'
            });
        }
    }
);

/**
 * GET /api/problems/:id/verify-signature
 * Verify the approval signature of a problem
 */
router.get('/:id/verify-signature', authenticateToken, async (req, res) => {
    try {
        const problemId = req.params.id;

        const problem = db.prepare(`
            SELECT p.*, u.public_key as approver_public_key
            FROM problems p
            LEFT JOIN users u ON p.approved_by = u.id
            WHERE p.id = ?
        `).get(problemId);

        if (!problem) {
            return res.status(404).json({
                error: 'Not found',
                message: 'Problem not found'
            });
        }

        if (!problem.approval_signature) {
            return res.status(400).json({
                error: 'No signature',
                message: 'Problem has not been approved'
            });
        }

        // Verify signature
        const isValid = crypto.verifySignature(
            problem.approval_data,
            problem.approval_signature,
            problem.approver_public_key
        );

        res.json({
            success: true,
            verification: {
                problemId,
                signatureValid: isValid,
                approvalData: JSON.parse(problem.approval_data),
                signature: problem.approval_signature
            }
        });

    } catch (error) {
        console.error('Verify signature error:', error);
        res.status(500).json({
            error: 'Server error',
            message: 'Failed to verify signature'
        });
    }
});

module.exports = router;
