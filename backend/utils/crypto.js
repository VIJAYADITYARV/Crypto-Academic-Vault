/**
 * Cryptographic Utilities Module
 * Implements: Password hashing, SHA-256, AES-256, RSA, Base64
 */

const crypto = require('crypto');
const bcrypt = require('bcryptjs');

// ==================== PASSWORD HASHING (bcrypt with salt) ====================

/**
 * Hash a password using bcrypt with auto-generated salt
 * @param {string} password - Plain text password
 * @returns {Promise<string>} - Hashed password
 */
async function hashPassword(password) {
    const saltRounds = 12;
    return await bcrypt.hash(password, saltRounds);
}

/**
 * Verify a password against its hash
 * @param {string} password - Plain text password
 * @param {string} hash - Stored hash
 * @returns {Promise<boolean>} - True if match
 */
async function verifyPassword(password, hash) {
    return await bcrypt.compare(password, hash);
}

// ==================== SHA-256 HASHING ====================

/**
 * Generate SHA-256 hash of data
 * @param {string} data - Data to hash
 * @returns {string} - Hex-encoded hash
 */
function sha256Hash(data) {
    return crypto.createHash('sha256').update(data, 'utf8').digest('hex');
}

// ==================== AES-256 ENCRYPTION ====================

/**
 * Generate a random 256-bit AES key
 * @returns {string} - Base64-encoded key
 */
function generateAESKey() {
    return crypto.randomBytes(32).toString('base64');
}

/**
 * Encrypt data using AES-256-CBC
 * @param {string} plaintext - Data to encrypt
 * @param {string} keyBase64 - Base64-encoded AES key
 * @returns {object} - { iv, encrypted } both Base64-encoded
 */
function encryptAES(plaintext, keyBase64) {
    const key = Buffer.from(keyBase64, 'base64');
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
    
    let encrypted = cipher.update(plaintext, 'utf8', 'base64');
    encrypted += cipher.final('base64');
    
    return {
        iv: iv.toString('base64'),
        encrypted: encrypted
    };
}

/**
 * Decrypt data using AES-256-CBC
 * @param {string} encryptedBase64 - Base64-encoded ciphertext
 * @param {string} ivBase64 - Base64-encoded IV
 * @param {string} keyBase64 - Base64-encoded AES key
 * @returns {string} - Decrypted plaintext
 */
function decryptAES(encryptedBase64, ivBase64, keyBase64) {
    const key = Buffer.from(keyBase64, 'base64');
    const iv = Buffer.from(ivBase64, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-cbc', key, iv);
    
    let decrypted = decipher.update(encryptedBase64, 'base64', 'utf8');
    decrypted += decipher.final('utf8');
    
    return decrypted;
}

// ==================== RSA KEY PAIR GENERATION ====================

/**
 * Generate RSA 2048-bit key pair
 * @returns {object} - { publicKey, privateKey } in PEM format
 */
function generateRSAKeyPair() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: {
            type: 'spki',
            format: 'pem'
        },
        privateKeyEncoding: {
            type: 'pkcs8',
            format: 'pem'
        }
    });
    
    return { publicKey, privateKey };
}

// ==================== RSA ENCRYPTION/DECRYPTION ====================

/**
 * Encrypt data using RSA public key (for key exchange)
 * @param {string} data - Data to encrypt (typically an AES key)
 * @param {string} publicKeyPem - PEM-formatted public key
 * @returns {string} - Base64-encoded encrypted data
 */
function encryptRSA(data, publicKeyPem) {
    const encrypted = crypto.publicEncrypt(
        {
            key: publicKeyPem,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256'
        },
        Buffer.from(data, 'utf8')
    );
    return encrypted.toString('base64');
}

/**
 * Decrypt data using RSA private key
 * @param {string} encryptedBase64 - Base64-encoded encrypted data
 * @param {string} privateKeyPem - PEM-formatted private key
 * @returns {string} - Decrypted data
 */
function decryptRSA(encryptedBase64, privateKeyPem) {
    const decrypted = crypto.privateDecrypt(
        {
            key: privateKeyPem,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256'
        },
        Buffer.from(encryptedBase64, 'base64')
    );
    return decrypted.toString('utf8');
}

// ==================== DIGITAL SIGNATURES ====================

/**
 * Sign data using RSA private key (hash + sign)
 * @param {string} data - Data to sign
 * @param {string} privateKeyPem - PEM-formatted private key
 * @returns {string} - Base64-encoded signature
 */
function signData(data, privateKeyPem) {
    const sign = crypto.createSign('SHA256');
    sign.update(data, 'utf8');
    sign.end();
    
    const signature = sign.sign(privateKeyPem, 'base64');
    return signature;
}

/**
 * Verify digital signature using RSA public key
 * @param {string} data - Original data
 * @param {string} signatureBase64 - Base64-encoded signature
 * @param {string} publicKeyPem - PEM-formatted public key
 * @returns {boolean} - True if signature is valid
 */
function verifySignature(data, signatureBase64, publicKeyPem) {
    const verify = crypto.createVerify('SHA256');
    verify.update(data, 'utf8');
    verify.end();
    
    return verify.verify(publicKeyPem, signatureBase64, 'base64');
}

// ==================== BASE64 ENCODING ====================

/**
 * Encode buffer to Base64 string
 * @param {Buffer} buffer - Data buffer
 * @returns {string} - Base64 string
 */
function toBase64(buffer) {
    if (Buffer.isBuffer(buffer)) {
        return buffer.toString('base64');
    }
    return Buffer.from(buffer, 'utf8').toString('base64');
}

/**
 * Decode Base64 string to buffer
 * @param {string} base64String - Base64 string
 * @returns {Buffer} - Data buffer
 */
function fromBase64(base64String) {
    return Buffer.from(base64String, 'base64');
}

/**
 * Decode Base64 string to UTF-8 string
 * @param {string} base64String - Base64 string
 * @returns {string} - UTF-8 string
 */
function fromBase64ToString(base64String) {
    return Buffer.from(base64String, 'base64').toString('utf8');
}

// ==================== OTP GENERATION ====================

/**
 * Generate a 6-digit OTP
 * @returns {string} - 6-digit OTP code
 */
function generateOTP() {
    return Math.floor(100000 + Math.random() * 900000).toString();
}

// ==================== EXPORTS ====================

module.exports = {
    // Password hashing
    hashPassword,
    verifyPassword,
    
    // SHA-256
    sha256Hash,
    
    // AES
    generateAESKey,
    encryptAES,
    decryptAES,
    
    // RSA
    generateRSAKeyPair,
    encryptRSA,
    decryptRSA,
    
    // Digital signatures
    signData,
    verifySignature,
    
    // Base64
    toBase64,
    fromBase64,
    fromBase64ToString,
    
    // OTP
    generateOTP
};
