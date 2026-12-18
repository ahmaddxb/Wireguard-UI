import { state, showToast } from './state.js';

export function showLoginModal() {
    const modal = document.getElementById('modal-login');
    const errEl = document.getElementById('login-error-msg');
    if (errEl) errEl.style.display = 'none';
    if (modal) modal.classList.add('active');
    const input = document.getElementById('login-password-input');
    if (input) setTimeout(() => input.focus(), 50);
}

export function hideLoginModal() {
    const modal = document.getElementById('modal-login');
    if (modal) modal.classList.remove('active');
}

export function updateAuthUi() {
    const logoutBtn = document.getElementById('btn-logout');
    if (logoutBtn) {
        logoutBtn.style.display = state.authEnabled && state.authenticated ? 'inline-flex' : 'none';
    }
}

export async function extractErrorMessage(res, fallback) {
    try {
        const text = await res.text();
        if (!text) return fallback;
        try {
            const data = JSON.parse(text);
            if (data && data.error) return data.error;
            if (data && data.message) return data.message;
        } catch {
            return text;
        }
    } catch {
        // Ignore parse error
    }
    return fallback;
}

export async function apiFetch(url, options = {}) {
    const res = await fetch(url, {
        credentials: 'same-origin',
        ...options,
    });
    if (res.status === 401) {
        state.authenticated = false;
        updateAuthUi();
        showLoginModal();
    }
    return res;
}

export async function checkAuthStatus() {
    try {
        const res = await fetch('/api/auth/status', { credentials: 'same-origin' });
        if (!res.ok) return true;
        const data = await res.json();
        state.authEnabled = !!data.auth_enabled;
        state.authenticated = !!data.authenticated;
        updateAuthUi();
        if (state.authEnabled && !state.authenticated) {
            showLoginModal();
            return false;
        }
        hideLoginModal();
        return true;
    } catch {
        return true;
    }
}

export async function submitLogin(e, onSuccess) {
    if (e) e.preventDefault();
    const input = document.getElementById('login-password-input');
    const errEl = document.getElementById('login-error-msg');
    const password = input ? input.value : '';

    try {
        const res = await fetch('/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify({ password }),
        });

        if (res.ok) {
            state.authenticated = true;
            if (input) input.value = '';
            hideLoginModal();
            updateAuthUi();
            showToast('Signed in successfully', 'success');
            if (typeof onSuccess === 'function') {
                await onSuccess();
            }
        } else {
            const msg = await extractErrorMessage(res, 'Invalid password');
            if (errEl) {
                errEl.textContent = msg;
                errEl.style.display = 'block';
            }
        }
    } catch (err) {
        if (errEl) {
            errEl.textContent = err.message || 'Login failed';
            errEl.style.display = 'block';
        }
    }
}

export async function logoutUser() {
    try {
        await fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' });
    } catch {
        // Ignore network errors
    }
    if (state.eventSource) {
        state.eventSource.close();
        state.eventSource = null;
        state.sseConnected = false;
    }
    state.authenticated = false;
    updateAuthUi();
    showLoginModal();
}

export function setDaemonStatusLabel(label) {
    const statusEl = document.getElementById('status-text');
    if (statusEl) statusEl.textContent = label;
}

export function connectTelemetryStream({ onTelemetry, onFallback }) {
    if (typeof EventSource === 'undefined') {
        setDaemonStatusLabel('Daemon Active');
        return;
    }

    if (state.eventSource) {
        state.eventSource.close();
        state.eventSource = null;
    }

    const es = new EventSource('/api/events');
    state.eventSource = es;

    es.onopen = () => {
        state.sseConnected = true;
        setDaemonStatusLabel('Live SSE Stream');
    };

    es.addEventListener('telemetry', (evt) => {
        try {
            const payload = JSON.parse(evt.data);
            if (Array.isArray(payload.peers)) {
                state.allPeersCache = payload.peers;
            }
            if (Array.isArray(payload.overviews)) {
                state.currentOverviews = payload.overviews;
            }
            if (typeof onTelemetry === 'function') {
                onTelemetry(payload);
            }
        } catch (err) {
            console.error('SSE telemetry parse error:', err);
        }
    });

    es.onerror = () => {
        state.sseConnected = false;
        setDaemonStatusLabel('Polling Active');
        if (typeof onFallback === 'function') {
            onFallback();
        }
    };
}
