/**
 * Secure Academic Problem Lifecycle Management System
 * Main Server Entry Point
 */

const express = require('express');
const cors = require('cors');
const path = require('path');

// Initialize Express app
const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors({
    origin: '*',
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Serve static files from frontend
app.use(express.static(path.join(__dirname, '..', 'frontend')));

// API Routes
const authRoutes = require('./routes/auth');
const problemRoutes = require('./routes/problems');
const submissionRoutes = require('./routes/submissions');
const auditRoutes = require('./routes/audit');

app.use('/api/auth', authRoutes);
app.use('/api/problems', problemRoutes);
app.use('/api/submissions', submissionRoutes);
app.use('/api/audit', auditRoutes);

// Health check
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// API Documentation
app.get('/api', (req, res) => {
    res.json({
        name: 'Secure Academic Problem Lifecycle Management System API',
        version: '1.0.0',
        endpoints: {
            auth: {
                'POST /api/auth/register': 'Register a new user',
                'POST /api/auth/login': 'Login and receive OTP',
                'POST /api/auth/verify-otp': 'Verify OTP and receive JWT'
            },
            problems: {
                'GET /api/problems': 'List problems (filtered by role)',
                'POST /api/problems': 'Create a problem (Faculty)',
                'GET /api/problems/:id': 'Get problem details',
                'POST /api/problems/:id/approve': 'Approve problem (Admin)',
                'POST /api/problems/:id/reject': 'Reject problem (Admin)',
                'GET /api/problems/:id/verify-signature': 'Verify approval signature'
            },
            submissions: {
                'GET /api/submissions': 'List submissions (role-filtered)',
                'POST /api/submissions': 'Submit solution (Student)',
                'GET /api/submissions/:id': 'Get submission details',
                'POST /api/submissions/:id/evaluate': 'Evaluate submission (Faculty)'
            },
            audit: {
                'GET /api/audit': 'View audit logs (Admin)',
                'GET /api/audit/verify': 'Verify log integrity (Admin)',
                'GET /api/audit/stats': 'Get audit statistics (Admin)'
            }
        },
        security: {
            authentication: 'JWT + MFA (Password + OTP)',
            authorization: 'Role-Based Access Control (RBAC)',
            encryption: 'AES-256-CBC',
            hashing: 'bcrypt (passwords), SHA-256 (content)',
            signatures: 'RSA-SHA256 (approvals, evaluations)',
            encoding: 'Base64'
        }
    });
});

// Serve frontend pages
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, '..', 'frontend', 'index.html'));
});

// Login Page
app.get('/login', (req, res) => {
    res.sendFile(path.join(__dirname, '..', 'frontend', 'login.html'));
});

// Catch-all for SPA
app.get('*', (req, res) => {
    // If it's an API route that doesn't exist, return 404
    if (req.path.startsWith('/api/')) {
        return res.status(404).json({ error: 'API endpoint not found' });
    }
    // For other paths, redirect back to home or serve landing page
    res.sendFile(path.join(__dirname, '..', 'frontend', 'index.html'));
});

// Error handling middleware
app.use((err, req, res, next) => {
    console.error('Error:', err.message);
    res.status(500).json({
        success: false,
        message: 'Internal server error',
        error: process.env.NODE_ENV === 'development' ? err.message : undefined
    });
});

// Initialize database and start server
const { initializeDatabase } = require('./config/database');

async function startServer() {
    try {
        await initializeDatabase();

        app.listen(PORT, () => {
            console.log('╔════════════════════════════════════════════════════════════╗');
            console.log('║  Secure Academic Problem Lifecycle Management System       ║');
            console.log('╠════════════════════════════════════════════════════════════╣');
            console.log(`║  🚀 Server running at: http://localhost:${PORT}             ║`);
            console.log('║  📚 API Docs: http://localhost:3000/api                    ║');
            console.log('╠════════════════════════════════════════════════════════════╣');
            console.log('║  Security Features:                                        ║');
            console.log('║  ✅ Password hashing (bcrypt)                              ║');
            console.log('║  ✅ SHA-256 content hashing                                ║');
            console.log('║  ✅ AES-256-CBC encryption                                 ║');
            console.log('║  ✅ RSA-2048 key exchange                                  ║');
            console.log('║  ✅ RSA digital signatures                                 ║');
            console.log('║  ✅ Base64 encoding                                        ║');
            console.log('║  ✅ JWT + MFA authentication                               ║');
            console.log('║  ✅ RBAC authorization                                     ║');
            console.log('║  ✅ Tamper-evident audit logging                           ║');
            console.log('╚════════════════════════════════════════════════════════════╝');
        });
    } catch (error) {
        console.error('Failed to start server:', error);
        process.exit(1);
    }
}

startServer();
