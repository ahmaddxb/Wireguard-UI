export const state = {
    currentPeers: [],
    allPeersCache: [],
    currentOverviews: [],
    currentQrPeerId: null,
    currentInterfaceId: localStorage.getItem('wgui_current_interface') || 'wg0',
    currentInterfaces: [],
    siteViewMode: localStorage.getItem('wgui_site_view_mode') || 'grid',
    clientViewMode: localStorage.getItem('wgui_client_view_mode') || 'grid',
    siteSortOrder: localStorage.getItem('wgui_site_sort') || 'custom',
    clientSortOrder: localStorage.getItem('wgui_client_sort') || 'custom',
    isDraggingActive: false,
    dashboardPollingTimer: null,
    eventSource: null,
    sseConnected: false,
    authEnabled: false,
    authenticated: true,
    iperfIsReverse: false,
    bandwidthChartState: null,
    lastChartFetchAt: 0,
};

export function formatBytes(bytes) {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

export function formatSpeed(bytesPerSec) {
    if (!bytesPerSec || bytesPerSec === 0) return '0 B/s';
    const k = 1024;
    const sizes = ['B/s', 'KB/s', 'MB/s', 'GB/s'];
    const i = Math.floor(Math.log(bytesPerSec) / Math.log(k));
    return parseFloat((bytesPerSec / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

export function formatHandshake(ts) {
    if (!ts || ts === 0) return { text: 'Never Connected', class: 'gray' };
    const nowSec = Math.floor(Date.now() / 1000);
    const diff = nowSec - ts;
    if (diff < 0) return { text: 'Just Now', class: 'green' };
    if (diff < 120) return { text: `${diff}s ago`, class: 'green' };
    if (diff < 3600) return { text: `${Math.floor(diff / 60)}m ago`, class: 'yellow' };
    if (diff < 86400) return { text: `${Math.floor(diff / 3600)}h ago`, class: 'gray' };
    return { text: `${Math.floor(diff / 86400)}d ago`, class: 'gray' };
}

export function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/[&<>"']/g, match => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;',
    }[match]));
}

export function formatLatency(ms) {
    if (ms === null || ms === undefined || ms === 0) {
        return '<span class="metric-badge gray">--</span>';
    }
    if (ms < 50) return `<span class="metric-badge green">🟢 ${ms} ms</span>`;
    if (ms < 150) return `<span class="metric-badge yellow">🟡 ${ms} ms</span>`;
    return `<span class="metric-badge red">🔴 ${ms} ms</span>`;
}

export function showToast(msg, type = 'success') {
    const container = document.getElementById('toast-container');
    if (!container) return;
    const toast = document.createElement('div');
    toast.style.cssText = 'background: var(--bg-card); color: var(--text-main); border: 1px solid var(--border-glow); padding: 0.75rem 1.25rem; border-radius: var(--radius-md); box-shadow: 0 8px 24px rgba(0,0,0,0.4); font-size: 0.9rem; font-weight: 500; display: flex; align-items: center; gap: 0.5rem; transition: all 0.3s ease; opacity: 0; transform: translateY(10px);';
    const dotColor = type === 'success' ? 'var(--accent-green)' : (type === 'info' ? 'var(--accent-cyan)' : 'var(--accent-red)');
    toast.innerHTML = `<span style="color: ${dotColor}">●</span> ${escapeHtml(msg)}`;
    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '1';
        toast.style.transform = 'translateY(0)';
    }, 10);
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(10px)';
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}

export async function copyToClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
        try {
            await navigator.clipboard.writeText(text);
            return true;
        } catch {
            // Fall through to execCommand
        }
    }
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.left = '-999999px';
    textarea.style.top = '-999999px';
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    let success = false;
    try {
        success = document.execCommand('copy');
    } catch {
        success = false;
    }
    document.body.removeChild(textarea);
    return success;
}

export function closeModals() {
    document.querySelectorAll('.modal-overlay').forEach(el => {
        if (el.id !== 'modal-login') {
            el.classList.remove('active');
        }
    });
}
