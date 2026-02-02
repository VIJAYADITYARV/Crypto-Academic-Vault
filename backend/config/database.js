/**
 * Database Configuration and Initialization
 * SQLite3 database with sql.js (pure JavaScript)
 */

const initSqlJs = require('sql.js');
const fs = require('fs');
const path = require('path');
const crypto = require('../utils/crypto');

// Database file path
const dbPath = path.join(__dirname, '..', 'database.sqlite');

let db = null;
let SQL = null;

/**
 * Initialize the database
 */
async function initializeDatabase() {
    if (db) return db;

    SQL = await initSqlJs();

    // Load existing database or create new one
    try {
        if (fs.existsSync(dbPath)) {
            const buffer = fs.readFileSync(dbPath);
            db = new SQL.Database(buffer);
        } else {
            db = new SQL.Database();
        }
    } catch (e) {
        db = new SQL.Database();
    }

    // Enable foreign keys
    db.run('PRAGMA foreign_keys = ON');

    // Create tables
    db.run(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('student', 'faculty', 'admin')),
            public_key TEXT,
            private_key TEXT,
            failed_attempts INTEGER DEFAULT 0,
            lockout_until TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        )
    `);

    // Migration: Add columns if they don't exist
    try {
        const columns = db.exec("PRAGMA table_info(users)");
        const columnNames = columns[0].values.map(v => v[1]);
        if (!columnNames.includes('failed_attempts')) {
            db.run("ALTER TABLE users ADD COLUMN failed_attempts INTEGER DEFAULT 0");
        }
        if (!columnNames.includes('lockout_until')) {
            db.run("ALTER TABLE users ADD COLUMN lockout_until TEXT");
        }
    } catch (e) {
        console.error('Migration error:', e.message);
    }

    db.run(`
        CREATE TABLE IF NOT EXISTS otps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            otp_code TEXT NOT NULL,
            purpose TEXT DEFAULT 'login',
            expires_at TEXT NOT NULL,
            used INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    `);

    db.run(`
        CREATE TABLE IF NOT EXISTS problems (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content_encrypted TEXT NOT NULL,
            content_iv TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            aes_key_encrypted TEXT NOT NULL,
            created_by INTEGER NOT NULL,
            status TEXT DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'rejected')),
            approval_signature TEXT,
            approval_data TEXT,
            approved_by INTEGER,
            rejection_reason TEXT,
            created_at TEXT DEFAULT (datetime('now')),
            approved_at TEXT,
            FOREIGN KEY (created_by) REFERENCES users(id),
            FOREIGN KEY (approved_by) REFERENCES users(id)
        )
    `);

    db.run(`
        CREATE TABLE IF NOT EXISTS submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            problem_id INTEGER NOT NULL,
            student_id INTEGER NOT NULL,
            content_encrypted TEXT NOT NULL,
            content_iv TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            aes_key_encrypted TEXT NOT NULL,
            submitted_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (problem_id) REFERENCES problems(id),
            FOREIGN KEY (student_id) REFERENCES users(id)
        )
    `);

    db.run(`
        CREATE TABLE IF NOT EXISTS evaluations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            submission_id INTEGER NOT NULL UNIQUE,
            faculty_id INTEGER NOT NULL,
            marks INTEGER NOT NULL,
            remarks_encrypted TEXT,
            remarks_iv TEXT,
            evaluation_signature TEXT NOT NULL,
            evaluation_data TEXT NOT NULL,
            evaluated_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (submission_id) REFERENCES submissions(id),
            FOREIGN KEY (faculty_id) REFERENCES users(id)
        )
    `);

    db.run(`
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT,
            role TEXT,
            action TEXT NOT NULL,
            target_type TEXT,
            target_id INTEGER,
            details TEXT,
            ip_address TEXT,
            timestamp TEXT DEFAULT (datetime('now')),
            previous_hash TEXT,
            log_hash TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    `);

    saveDatabase();
    console.log('✅ Database initialized successfully');

    return db;
}

/**
 * Save database to file
 */
function saveDatabase() {
    if (db) {
        const data = db.export();
        const buffer = Buffer.from(data);
        fs.writeFileSync(dbPath, buffer);
    }
}

/**
 * Get database instance (sync wrapper)
 */
function getDb() {
    return db;
}

/**
 * Prepare and run a query
 */
const dbWrapper = {
    prepare: (sql) => {
        return {
            run: (...params) => {
                try {
                    if (params.length > 0) {
                        db.run(sql, params);
                    } else {
                        db.run(sql);
                    }
                    saveDatabase();
                    const result = db.exec("SELECT last_insert_rowid()");
                    return { lastInsertRowid: result[0]?.values[0]?.[0] };
                } catch (e) {
                    console.error('DB run error:', e.message, 'SQL:', sql);
                    throw e;
                }
            },
            get: (...params) => {
                try {
                    const stmt = db.prepare(sql);
                    if (params.length > 0) {
                        stmt.bind(params);
                    }
                    if (stmt.step()) {
                        const row = stmt.getAsObject();
                        stmt.free();
                        return row;
                    }
                    stmt.free();
                    return undefined;
                } catch (e) {
                    console.error('DB get error:', e.message, 'SQL:', sql);
                    throw e;
                }
            },
            all: (...params) => {
                try {
                    const stmt = db.prepare(sql);
                    if (params.length > 0) {
                        stmt.bind(params);
                    }
                    const results = [];
                    while (stmt.step()) {
                        results.push(stmt.getAsObject());
                    }
                    stmt.free();
                    return results;
                } catch (e) {
                    console.error('DB all error:', e.message, 'SQL:', sql);
                    throw e;
                }
            }
        };
    },
    exec: (sql) => {
        db.run(sql);
        saveDatabase();
    }
};


/**
 * Create an audit log entry with hash chain
 */
function createAuditLog(logData) {
    // Get the previous log entry for hash chaining
    const stmt = db.prepare('SELECT log_hash FROM audit_logs ORDER BY id DESC LIMIT 1');
    let previousHash = '0';
    if (stmt.step()) {
        previousHash = stmt.getAsObject().log_hash;
    }
    stmt.free();

    const timestamp = new Date().toISOString();

    // Create the log data string for hashing
    const logString = JSON.stringify({
        user_id: logData.user_id,
        username: logData.username,
        role: logData.role,
        action: logData.action,
        target_type: logData.target_type,
        target_id: logData.target_id,
        details: logData.details,
        timestamp: timestamp,
        previous_hash: previousHash
    });

    // Generate hash of this log entry
    const logHash = crypto.sha256Hash(logString);

    // Insert the log entry
    db.run(`
        INSERT INTO audit_logs (user_id, username, role, action, target_type, target_id, details, ip_address, timestamp, previous_hash, log_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `, [
        logData.user_id,
        logData.username,
        logData.role,
        logData.action,
        logData.target_type,
        logData.target_id,
        logData.details,
        logData.ip_address || null,
        timestamp,
        previousHash,
        logHash
    ]);

    saveDatabase();
}

/**
 * Verify the integrity of the audit log chain
 */
function verifyAuditLogIntegrity() {
    const stmt = db.prepare('SELECT * FROM audit_logs ORDER BY id ASC');
    const logs = [];
    while (stmt.step()) {
        logs.push(stmt.getAsObject());
    }
    stmt.free();

    if (logs.length === 0) {
        return { valid: true, details: 'No logs to verify' };
    }

    let previousHash = '0';

    for (const log of logs) {
        // Verify previous hash matches
        if (log.previous_hash !== previousHash) {
            return {
                valid: false,
                details: `Chain broken at log ID ${log.id}: previous_hash mismatch`
            };
        }

        // Recalculate and verify the log hash
        const logString = JSON.stringify({
            user_id: log.user_id,
            username: log.username,
            role: log.role,
            action: log.action,
            target_type: log.target_type,
            target_id: log.target_id,
            details: log.details,
            timestamp: log.timestamp,
            previous_hash: log.previous_hash
        });

        const calculatedHash = crypto.sha256Hash(logString);

        if (calculatedHash !== log.log_hash) {
            return {
                valid: false,
                details: `Hash mismatch at log ID ${log.id}: possible tampering detected`
            };
        }

        previousHash = log.log_hash;
    }

    return { valid: true, details: `All ${logs.length} log entries verified` };
}

module.exports = {
    initializeDatabase,
    getDb,
    db: dbWrapper,
    createAuditLog,
    verifyAuditLogIntegrity,
    saveDatabase
};
