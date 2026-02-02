/**
 * Submissions Routes
 * Handles solution submission and evaluation
 */

const express = require('express');
const router = express.Router();
const { db, createAuditLog } = require('../config/database');
const crypto = require('../utils/crypto');
const { authenticateToken, requireMFA, verifyOTP } = require('../middleware/auth');
const { requirePermission, requireRole } = require('../middleware/rbac');

/**
 * POST /api/submissions
 * Submit a solution (Student only)
 * - Solution is hashed (SHA-256) and encrypted (AES)
 */
router.post('/',
    authenticateToken,
    requireMFA,
    requirePermission('canSubmitSolutions'),
    async (req, res) => {
        try {
            const { problemId, content } = req.body;

            if (!problemId || !content) {
                return res.status(400).json({
                    error: 'Validation error',
                    message: 'Problem ID and content are required'
                });
            }

            // Check if problem exists and is approved
            const problem = db.prepare('SELECT * FROM problems WHERE id = ?').get(problemId);

            if (!problem) {
                return res.status(404).json({
                    error: 'Not found',
                    message: 'Problem not found'
                });
            }

            if (problem.status !== 'approved') {
                return res.status(400).json({
                    error: 'Invalid state',
                    message: 'You can only submit solutions for approved problems'
                });
            }

            // Check if student already submitted for this problem
            const existingSubmission = db.prepare(
                'SELECT id FROM submissions WHERE problem_id = ? AND student_id = ?'
            ).get(problemId, req.user.userId);

            if (existingSubmission) {
                return res.status(409).json({
                    error: 'Conflict',
                    message: 'You have already submitted a solution for this problem'
                });
            }

            // Get student's info
            const student = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.userId);

            // 1. Hash the content (SHA-256 for integrity)
            const contentHash = crypto.sha256Hash(content);

            // 2. Generate AES key for this submission
            const aesKey = crypto.generateAESKey();

            // 3. Encrypt content with AES
            const { iv, encrypted } = crypto.encryptAES(content, aesKey);

            // 4. Encrypt AES key with faculty's public key
            // Get a faculty member's public key
            const faculty = db.prepare("SELECT public_key FROM users WHERE role = 'faculty' LIMIT 1").get();

            let aesKeyEncrypted;
            if (faculty) {
                aesKeyEncrypted = crypto.encryptRSA(aesKey, faculty.public_key);
            } else {
                aesKeyEncrypted = crypto.encryptRSA(aesKey, student.public_key);
            }

            // 5. Insert submission
            const stmt = db.prepare(`
                INSERT INTO submissions (problem_id, student_id, content_encrypted, content_iv, content_hash, aes_key_encrypted)
                VALUES (?, ?, ?, ?, ?, ?)
            `);

            const result = stmt.run(problemId, req.user.userId, encrypted, iv, contentHash, aesKeyEncrypted);

            // Audit log
            createAuditLog({
                user_id: req.user.userId,
                username: req.user.username,
                role: req.user.role,
                action: 'SOLUTION_SUBMITTED',
                target_type: 'submission',
                target_id: result.lastInsertRowid,
                details: `Solution submitted for problem ${problemId} with SHA-256 hash and AES encryption`
            });

            res.status(201).json({
                success: true,
                message: 'Solution submitted successfully',
                submission: {
                    id: result.lastInsertRowid,
                    problemId,
                    contentHash,
                    encrypted: true,
                    submittedAt: new Date().toISOString()
                }
            });

        } catch (error) {
            console.error('Submit solution error:', error);
            res.status(500).json({
                error: 'Server error',
                message: 'Failed to submit solution'
            });
        }
    }
);

/**
 * GET /api/submissions
 * List submissions based on role
 * - Students see only their own submissions
 * - Faculty see all submissions for evaluation
 * - Admin sees all
 */
router.get('/', authenticateToken, async (req, res) => {
    try {
        let submissions;
        const role = req.user.role;
        const { problemId } = req.query;

        if (role === 'student') {
            // Students see only their own submissions
            let query = `
                SELECT s.id, s.problem_id, p.title as problem_title, s.content_hash, s.submitted_at,
                       e.marks, e.evaluated_at
                FROM submissions s
                JOIN problems p ON s.problem_id = p.id
                LEFT JOIN evaluations e ON s.id = e.submission_id
                WHERE s.student_id = ?
            `;
            const params = [req.user.userId];

            if (problemId) {
                query += ' AND s.problem_id = ?';
                params.push(problemId);
            }

            query += ' ORDER BY s.submitted_at DESC';
            submissions = db.prepare(query).all(...params);

        } else if (role === 'faculty' || role === 'admin') {
            // Faculty and Admin see all submissions
            let query = `
                SELECT s.id, s.problem_id, p.title as problem_title, 
                       s.student_id, u.username as student_name,
                       s.content_hash, s.submitted_at,
                       e.id as evaluation_id, e.marks, e.evaluated_at
                FROM submissions s
                JOIN problems p ON s.problem_id = p.id
                JOIN users u ON s.student_id = u.id
                LEFT JOIN evaluations e ON s.id = e.submission_id
            `;
            const params = [];

            if (problemId) {
                query += ' WHERE s.problem_id = ?';
                params.push(problemId);
            }

            query += ' ORDER BY s.submitted_at DESC';
            submissions = db.prepare(query).all(...params);
        }

        res.json({
            success: true,
            count: submissions.length,
            submissions
        });

    } catch (error) {
        console.error('List submissions error:', error);
        res.status(500).json({
            error: 'Server error',
            message: 'Failed to fetch submissions'
        });
    }
});

/**
 * GET /api/submissions/:id
 * Get submission details
 */
router.get('/:id', authenticateToken, async (req, res) => {
    try {
        const submissionId = req.params.id;

        const submission = db.prepare(`
            SELECT s.*, p.title as problem_title, u.username as student_name,
                   e.id as evaluation_id, e.marks, e.evaluation_signature, e.evaluated_at,
                   f.username as evaluator_name
            FROM submissions s
            JOIN problems p ON s.problem_id = p.id
            JOIN users u ON s.student_id = u.id
            LEFT JOIN evaluations e ON s.id = e.submission_id
            LEFT JOIN users f ON e.faculty_id = f.id
            WHERE s.id = ?
        `).get(submissionId);

        if (!submission) {
            return res.status(404).json({
                error: 'Not found',
                message: 'Submission not found'
            });
        }

        // Students can only see their own submissions
        if (req.user.role === 'student' && submission.student_id !== req.user.userId) {
            return res.status(403).json({
                error: 'Forbidden',
                message: 'You can only view your own submissions'
            });
        }

        // Decrypt content for authorized users
        let decryptedContent = null;

        if (req.user.role === 'faculty' || req.user.role === 'admin') {
            try {
                const currentUser = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.userId);
                const aesKey = crypto.decryptRSA(submission.aes_key_encrypted, currentUser.private_key);
                decryptedContent = crypto.decryptAES(submission.content_encrypted, submission.content_iv, aesKey);
            } catch (e) {
                // Try with student's key for fallback
                const student = db.prepare('SELECT private_key FROM users WHERE id = ?').get(submission.student_id);
                if (student) {
                    try {
                        const aesKey = crypto.decryptRSA(submission.aes_key_encrypted, student.private_key);
                        decryptedContent = crypto.decryptAES(submission.content_encrypted, submission.content_iv, aesKey);
                    } catch (e2) {
                        console.log('Could not decrypt with student key either');
                    }
                }
            }
        }

        res.json({
            success: true,
            submission: {
                id: submission.id,
                problemId: submission.problem_id,
                problemTitle: submission.problem_title,
                studentName: submission.student_name,
                content: decryptedContent,
                contentHash: submission.content_hash,
                submittedAt: submission.submitted_at,
                evaluation: submission.evaluation_id ? {
                    id: submission.evaluation_id,
                    marks: submission.marks,
                    evaluatorName: submission.evaluator_name,
                    signature: submission.evaluation_signature,
                    evaluatedAt: submission.evaluated_at
                } : null
            }
        });

    } catch (error) {
        console.error('Get submission error:', error);
        res.status(500).json({
            error: 'Server error',
            message: 'Failed to fetch submission'
        });
    }
});

/**
 * POST /api/submissions/:id/evaluate
 * Evaluate a submission (Faculty only)
 * - Requires MFA
 * - Creates digital signature of evaluation
 */
router.post('/:id/evaluate',
    authenticateToken,
    requireMFA,
    requirePermission('canEvaluateSubmissions'),
    async (req, res) => {
        try {
            const submissionId = req.params.id;
            const { marks, remarks, otp } = req.body;

            if (marks === undefined || marks === null) {
                return res.status(400).json({
                    error: 'Validation error',
                    message: 'Marks are required'
                });
            }

            // Additional OTP verification for evaluation
            if (otp) {
                const valid = verifyOTP(req.user.userId, otp, 'evaluation');
                if (!valid) {
                    return res.status(401).json({
                        error: 'MFA failed',
                        message: 'Invalid OTP for evaluation'
                    });
                }
            }

            const submission = db.prepare('SELECT * FROM submissions WHERE id = ?').get(submissionId);

            if (!submission) {
                return res.status(404).json({
                    error: 'Not found',
                    message: 'Submission not found'
                });
            }

            // Check if already evaluated
            const existingEvaluation = db.prepare('SELECT id FROM evaluations WHERE submission_id = ?').get(submissionId);

            if (existingEvaluation) {
                return res.status(409).json({
                    error: 'Conflict',
                    message: 'This submission has already been evaluated'
                });
            }

            // Get faculty's private key for signing
            const faculty = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.userId);

            // Optional: Encrypt remarks
            let remarksEncrypted = null;
            let remarksIv = null;

            if (remarks) {
                const aesKey = crypto.generateAESKey();
                const { iv, encrypted } = crypto.encryptAES(remarks, aesKey);
                remarksEncrypted = encrypted;
                remarksIv = iv;
            }

            // Create evaluation data for signature
            const evaluationData = JSON.stringify({
                submissionId: submissionId,
                submissionHash: submission.content_hash,
                marks: marks,
                evaluatedBy: req.user.userId,
                evaluatedAt: new Date().toISOString()
            });

            // Sign the evaluation with RSA private key
            const signature = crypto.signData(evaluationData, faculty.private_key);

            // Insert evaluation
            const stmt = db.prepare(`
                INSERT INTO evaluations (submission_id, faculty_id, marks, remarks_encrypted, remarks_iv, evaluation_signature, evaluation_data)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            `);

            const result = stmt.run(submissionId, req.user.userId, marks, remarksEncrypted, remarksIv, signature, evaluationData);

            // Audit log
            createAuditLog({
                user_id: req.user.userId,
                username: req.user.username,
                role: req.user.role,
                action: 'SUBMISSION_EVALUATED',
                target_type: 'evaluation',
                target_id: result.lastInsertRowid,
                details: `Submission ${submissionId} evaluated with marks: ${marks}, RSA signature applied`
            });

            res.status(201).json({
                success: true,
                message: 'Evaluation submitted successfully',
                evaluation: {
                    id: result.lastInsertRowid,
                    submissionId,
                    marks,
                    signature: signature,
                    signedBy: req.user.username,
                    signedAt: new Date().toISOString()
                }
            });

        } catch (error) {
            console.error('Evaluate submission error:', error);
            res.status(500).json({
                error: 'Server error',
                message: 'Failed to evaluate submission'
            });
        }
    }
);

/**
 * GET /api/submissions/:id/verify-evaluation
 * Verify the evaluation signature
 */
router.get('/:id/verify-evaluation', authenticateToken, async (req, res) => {
    try {
        const submissionId = req.params.id;

        const evaluation = db.prepare(`
            SELECT e.*, u.public_key as evaluator_public_key
            FROM evaluations e
            JOIN users u ON e.faculty_id = u.id
            WHERE e.submission_id = ?
        `).get(submissionId);

        if (!evaluation) {
            return res.status(404).json({
                error: 'Not found',
                message: 'Evaluation not found'
            });
        }

        // Verify signature
        const isValid = crypto.verifySignature(
            evaluation.evaluation_data,
            evaluation.evaluation_signature,
            evaluation.evaluator_public_key
        );

        res.json({
            success: true,
            verification: {
                submissionId,
                signatureValid: isValid,
                evaluationData: JSON.parse(evaluation.evaluation_data),
                signature: evaluation.evaluation_signature
            }
        });

    } catch (error) {
        console.error('Verify evaluation error:', error);
        res.status(500).json({
            error: 'Server error',
            message: 'Failed to verify evaluation'
        });
    }
});

module.exports = router;
