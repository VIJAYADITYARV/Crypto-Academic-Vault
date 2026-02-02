# 🛡️ Secure Academic Problem Lifecycle Management System

> **A fortress for academic integrity.** 
> A secure, full-stack web application designed to manage the entire lifecycle of academic problems—from creation to evaluation—with military-grade security standards.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Node](https://img.shields.io/badge/node-%3E%3D18-green.svg)
![Security](https://img.shields.io/badge/security-AES%20%7C%20RSA%20%7C%20SHA--256-red.svg)

## 📖 Overview

The **Secure Academic Problem Lifecycle Management System** is a next-generation platform that addresses the critical need for security and integrity in academic evaluations. Unlike traditional systems, this platform ensures that:

- **Problem Content** is encrypted at rest and in transit.
- **Approvals & Evaluations** are digitally signed and non-repudiatable.
- **User Actions** are logged in a tamper-evident, blockchain-like audit trail.
- **Access** is strictly controlled via multi-factor authentication and role-based policies.

## ✨ Key Features

### 🔐 Advanced Security Core
- **Content Encryption**: All problem descriptions and student submissions are encrypted using **AES-256-CBC**.
- **Digital Signatures**: Critical actions (Admin approvals, Faculty evaluations) are signed using **RSA-2048** keys to ensure authenticity and non-repudiation.
- **Data Integrity**: **SHA-256** hashing is used to verify that content has not been altered.
- **Tamper-Evident Logging**: Audit logs utilize a hash chain (Blockchain concept), making it impossible to delete or modify past logs without breaking the chain.

### 👤 Identity & Access
- **Multi-Factor Authentication (MFA)**: Secure login using strong passwords + time-based OTP.
- **Role-Based Access Control (RBAC)**: Distinct, isolated environments for:
  - **Students**: View approved problems, submit encrypted solutions.
  - **Faculty**: Create problems, evaluate submissions.
  - **Admins**: Approve problems, audit system integrity.

### 💻 Modern Experience
- **Responsive UI**: A sleek, dark-moded interface built for focus and clarity.
- **Real-time Feedback**: Instant validation and status updates.

---

## 🛠️ Technology Stack

- **Backend**: Node.js, Express.js
- **Database**: SQLite (with `sql.js` for portability)
- **Frontend**: HTML5, CSS3 (Modern Variables & Flexbox), Vanilla JavaScript
- **Cryptography**: 
  - `crypto` module (Node.js built-in)
  - `bcryptjs` (Password hashing)
  - `jsonwebtoken` (Session management)
  - `uuid` (Unique identifiers)

---

## 🚀 Getting Started

Follow these instructions to get a local copy of the project up and running.

### Prerequisites
- **Node.js**: Version 18.0.0 or higher
- **npm**: Installed with Node.js

### Installation

1.  **Clone the repository**
    ```bash
    git clone https://github.com/yourusername/cybereval.git
    cd cybereval
    ```

2.  **Install Application Dependencies**
    Navigate to the backend directory where the server logic resides.
    ```bash
    cd backend
    npm install
    ```

### Running the Application

1.  **Start the Server**
    From the `backend` directory:
    ```bash
    npm start
    ```
    
2.  **Access the Dashboard**
    Open your web browser and navigate to:
    ```
    http://localhost:3000
    ```

---

## 📚 Usage Guide

### 1. Registration
- Navigate to the **Register** page.
- Create accounts for different roles (`student`, `faculty`, `admin`) to test all workflows.

### 2. Faculty Workflow (Problem Creation)
- Login as **Faculty**.
- Click "Create Problem".
- The system will **Encrypt** the content and sign it.
- Status becomes `PENDING_APPROVAL`.

### 3. Admin Workflow (Approval)
- Login as **Admin**.
- Navigate to the dashboard to see pending problems.
- Click "Approve".
- The Admin's **Digital Signature** is attached to the approval.

### 4. Student Workflow (Submission)
- Login as **Student**.
- View approved problems (decrypted on the fly).
- Submit a solution.
- The solution is **Encrypted** before storage.

### 5. Audit & Verification
- Login as **Admin**.
- Visit the **Audit Logs** section.
- Click "Verify Integrity" to run a cryptographic check on the entire log chain.

---

## 🛡️ Security Implementation Details

| Component | Algorithm / Method | Purpose |
|-----------|--------------------|---------|
| **Passwords** | bcrypt (Salt rounds: 12) | Secure storage of credentials |
| **Session** | JWT (JSON Web Tokens) | Stateless, secure authentication |
| **MFA** | 6-Digit Time-based OTP | Two-factor authentication |
| **Encryption** | AES-256-CBC | Confidentiality of sensitive data |
| **Signatures** | RSA-SHA256 | Non-repudiation & Authenticity |
| **Integrity** | SHA-256 | content verification |
| **Audit** | Hash Chain (PrevHash + CurrHash) | Prevent log tampering |

---

## 📄 License

This project is open source and available under the [MIT License](LICENSE).

---

> Built with ❤️ for Secure Software Engineering.
