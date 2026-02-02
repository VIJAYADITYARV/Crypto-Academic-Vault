/**
 * Secure Academic Problem Lifecycle Management System
 * Frontend JavaScript Application
 */

// API Base URL
const API_BASE = 'http://localhost:3000/api';

// ==================== AUTH UTILITIES ====================

/**
 * Get stored authentication token
 */
function getToken() {
    return localStorage.getItem('token');
}

/**
 * Get current user data
 */
function getCurrentUser() {
    const user = localStorage.getItem('user');
    return user ? JSON.parse(user) : null;
}

/**
 * Check if user is authenticated
 */
function isAuthenticated() {
    return !!getToken();
}

/**
 * Logout user
 */
function logout() {
    localStorage.removeItem('token');
    localStorage.removeItem('user');
    window.location.href = '/login.html';
}

/**
 * Make authenticated API request
 */
async function apiRequest(endpoint, options = {}) {
    const token = getToken();

    const headers = {
        'Content-Type': 'application/json',
        ...(token && { 'Authorization': `Bearer ${token}` }),
        ...options.headers
    };

    const response = await fetch(`${API_BASE}${endpoint}`, {
        ...options,
        headers
    });

    // Handle 401/403 errors
    if (response.status === 401) {
        logout();
        throw new Error('Session expired. Please login again.');
    }

    if (response.status === 403) {
        throw new Error('Access denied. You do not have permission for this action.');
    }

    return response.json();
}

// ==================== UI UTILITIES ====================

/**
 * Show alert message
 */
function showAlert(containerId, type, message) {
    const container = document.getElementById(containerId);
    if (!container) return;

    const icons = {
        success: '',
        error: '',
        warning: '',
        info: ''
    };

    container.className = `alert alert-${type}`;
    container.innerHTML = `<span class="alert-icon">${icons[type]}</span><span>${message}</span>`;
    container.classList.remove('hidden');

    // Auto-hide success messages
    if (type === 'success') {
        setTimeout(() => container.classList.add('hidden'), 5000);
    }
}

/**
 * Hide alert
 */
function hideAlert(containerId) {
    const container = document.getElementById(containerId);
    if (container) container.classList.add('hidden');
}

/**
 * Format date
 */
function formatDate(dateString) {
    if (!dateString) return '-';
    const date = new Date(dateString);
    return date.toLocaleDateString('en-IN', {
        day: '2-digit',
        month: 'short',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
    });
}

/**
 * Get status badge HTML
 */
function getStatusBadge(status) {
    const badges = {
        pending: '<span class="badge badge-pending">Pending</span>',
        approved: '<span class="badge badge-approved">Approved</span>',
        rejected: '<span class="badge badge-rejected">Rejected</span>'
    };
    return badges[status] || status;
}

/**
 * Get role badge HTML
 */
function getRoleBadge(role) {
    const badges = {
        student: '<span class="badge badge-student">Student</span>',
        faculty: '<span class="badge badge-faculty">Faculty</span>',
        admin: '<span class="badge badge-admin">Admin</span>'
    };
    return badges[role] || role;
}

/**
 * Truncate long text
 */
function truncate(text, length = 50) {
    if (!text) return '';
    return text.length > length ? text.substring(0, length) + '...' : text;
}

/**
 * Get QR Code URL for data
 */
function getQRCodeUrl(data) {
    if (!data) return '';
    return `https://api.qrserver.com/v1/create-qr-code/?size=200x200&data=${encodeURIComponent(data)}&bgcolor=ffffff&color=0f172a&margin=10`;
}

// ==================== MODAL UTILITIES ====================

/**
 * Open modal
 */
function openModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
        modal.classList.add('active');
        document.body.style.overflow = 'hidden';
    }
}

/**
 * Close modal
 */
function closeModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
        modal.classList.remove('active');
        document.body.style.overflow = '';
    }
}

/**
 * Close modal on outside click
 */
function setupModalClose(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
        modal.addEventListener('click', (e) => {
            if (e.target === modal) {
                closeModal(modalId);
            }
        });
    }
}

// ==================== SIDEBAR UTILITIES ====================

/**
 * Setup sidebar navigation
 */
function setupSidebar() {
    const user = getCurrentUser();
    if (!user) return;

    // Update user info
    const userAvatar = document.querySelector('.user-avatar');
    const userName = document.querySelector('.user-name');
    const userRole = document.querySelector('.user-role');

    if (userAvatar) userAvatar.textContent = user.username.charAt(0).toUpperCase();
    if (userName) userName.textContent = user.username;
    if (userRole) userRole.textContent = user.role;

    // Setup logout button
    const logoutBtn = document.getElementById('logoutBtn');
    if (logoutBtn) {
        logoutBtn.addEventListener('click', logout);
    }

    // Highlight current nav item
    const currentPath = window.location.pathname;
    document.querySelectorAll('.nav-item').forEach(item => {
        if (item.getAttribute('href') === currentPath) {
            item.classList.add('active');
        }
    });
}

// ==================== PROBLEM UTILITIES ====================

/**
 * Load problems list
 */
async function loadProblems(containerId) {
    const container = document.getElementById(containerId);
    if (!container) return;

    try {
        const data = await apiRequest('/problems');

        if (data.problems && data.problems.length > 0) {
            container.innerHTML = data.problems.map((p, index) => `
                <tr class="stagger-item" style="animation-delay: ${index * 0.05}s">
                    <td>${p.id}</td>
                    <td><strong>${truncate(p.title, 40)}</strong></td>
                    <td>${getStatusBadge(p.status)}</td>
                    <td>${p.created_by_name || '-'}</td>
                    <td>${formatDate(p.created_at)}</td>
                    <td>
                        <button class="btn btn-sm btn-secondary" onclick="viewProblem(${p.id})">
                            View
                        </button>
                    </td>
                </tr>
            `).join('');
        } else {
            container.innerHTML = `
                <tr>
                    <td colspan="6">
                        <div class="empty-state">
                            <div class="empty-state-icon">📝</div>
                            <div class="empty-state-title">No problems found</div>
                            <div class="empty-state-text">Problems will appear here once created and approved.</div>
                        </div>
                    </td>
                </tr>
            `;
        }
    } catch (error) {
        container.innerHTML = `
            <tr>
                <td colspan="6">
                    <div class="alert alert-error">
                        <span class="alert-icon">⚠️</span>
                        <span>Failed to load problems: ${error.message}</span>
                    </div>
                </td>
            </tr>
        `;
    }
}

/**
 * Load submissions list
 */
async function loadSubmissions(containerId, problemId = null) {
    const container = document.getElementById(containerId);
    if (!container) return;

    try {
        let endpoint = '/submissions';
        if (problemId) endpoint += `?problemId=${problemId}`;

        const data = await apiRequest(endpoint);

        if (data.submissions && data.submissions.length > 0) {
            container.innerHTML = data.submissions.map((s, index) => `
                <tr class="stagger-item" style="animation-delay: ${index * 0.05}s">
                    <td>${s.id}</td>
                    <td>${truncate(s.problem_title, 30)}</td>
                    <td>${s.student_name || '-'}</td>
                    <td>${formatDate(s.submitted_at)}</td>
                    <td>${s.marks !== null ? `<strong>${s.marks}</strong>/100` : '<span class="text-muted">Not evaluated</span>'}</td>
                    <td>
                        <button class="btn btn-sm btn-secondary" onclick="viewSubmission(${s.id})">
                            View
                        </button>
                    </td>
                </tr>
            `).join('');
        } else {
            container.innerHTML = `
                <tr>
                    <td colspan="6">
                        <div class="empty-state">
                            <div class="empty-state-icon">📄</div>
                            <div class="empty-state-title">No submissions yet</div>
                            <div class="empty-state-text">Submissions will appear here once students submit solutions.</div>
                        </div>
                    </td>
                </tr>
            `;
        }
    } catch (error) {
        container.innerHTML = `
            <tr>
                <td colspan="6">
                    <div class="alert alert-error">
                        <span class="alert-icon">⚠️</span>
                        <span>Failed to load submissions: ${error.message}</span>
                    </div>
                </td>
            </tr>
        `;
    }
}

// ==================== INITIALIZATION ====================

/**
 * Check authentication on protected pages
 */
function requireAuth() {
    if (!isAuthenticated()) {
        window.location.href = '/login.html';
        return false;
    }
    return true;
}

/**
 * Check role access
 */
function requireRole(allowedRoles) {
    const user = getCurrentUser();
    if (!user || !allowedRoles.includes(user.role)) {
        alert('Access denied. You do not have permission to view this page.');
        window.location.href = '/login.html';
        return false;
    }
    return true;
}

// Initialize on DOM load
document.addEventListener('DOMContentLoaded', () => {
    setupSidebar();

    // Setup all modal close handlers
    document.querySelectorAll('.modal-overlay').forEach(modal => {
        setupModalClose(modal.id);
    });

    // Close modals on escape key
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            document.querySelectorAll('.modal-overlay.active').forEach(modal => {
                modal.classList.remove('active');
            });
            document.body.style.overflow = '';
        }
    });
});
