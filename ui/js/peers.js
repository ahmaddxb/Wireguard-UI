import {
    state,
    formatBytes,
    formatSpeed,
    formatHandshake,
    escapeHtml,
    formatLatency,
    showToast,
    copyToClipboard,
    closeModals,
} from './state.js';
import { apiFetch, extractErrorMessage } from './api.js';
import { renderBandwidthChart } from './charts.js';

export function applyTelemetryToView() {
    if (state.isDraggingActive) return;

    state.currentPeers = state.allPeersCache.filter(
        p => !p.interface_id || p.interface_id === state.currentInterfaceId,
    );

    const activeOverview = (state.currentOverviews || []).find(
        ov => ov.interface && ov.interface.id === state.currentInterfaceId,
    );
    if (activeOverview) {
        updateMetrics(activeOverview);
    }

    renderPeersOverview(state.currentPeers);
    renderClients(state.currentPeers);
    renderSites(state.currentPeers);

    const nowMs = Date.now();
    if (nowMs - state.lastChartFetchAt > 15000) {
        state.lastChartFetchAt = nowMs;
        renderBandwidthChart();
    }
}

export async function loadDashboardData() {
    if (state.allPeersCache.length > 0) {
        state.currentPeers = state.allPeersCache.filter(
            p => !p.interface_id || p.interface_id === state.currentInterfaceId,
        );
        renderPeersOverview(state.currentPeers);
        renderClients(state.currentPeers);
        renderSites(state.currentPeers);
    }

    try {
        const [overviewRes, peersRes] = await Promise.all([
            apiFetch(`/api/interfaces/${encodeURIComponent(state.currentInterfaceId)}/overview`).then(
                r => (r.ok ? r : apiFetch('/api/overview')),
            ),
            apiFetch('/api/peers'),
        ]);

        if (overviewRes.ok) {
            const overview = await overviewRes.json();
            updateMetrics(overview);
        }

        if (peersRes.ok) {
            state.allPeersCache = await peersRes.json();
            state.currentPeers = state.allPeersCache.filter(
                p => !p.interface_id || p.interface_id === state.currentInterfaceId,
            );
            renderPeersOverview(state.currentPeers);
            renderClients(state.currentPeers);
            renderSites(state.currentPeers);
            state.lastChartFetchAt = Date.now();
            renderBandwidthChart();
        }
    } catch (err) {
        console.error('Failed to load dashboard data:', err);
    }
}

export function updateMetrics(overview) {
    if (!overview || !overview.interface) return;
    const clientsEl = document.getElementById('metric-clients');
    if (clientsEl) clientsEl.textContent = `${overview.active_clients} / ${overview.total_clients}`;
    const sitesEl = document.getElementById('metric-sites');
    if (sitesEl) sitesEl.textContent = `${overview.active_site_tunnels} / ${overview.total_site_tunnels}`;
    const portEl = document.getElementById('metric-port');
    if (portEl) portEl.textContent = overview.interface.listen_port;

    let poolText = `Pool: ${overview.interface.address_pool}`;
    if (overview.interface.address_pool_v6) {
        poolText += ` • ${overview.interface.address_pool_v6}`;
    }
    const poolEl = document.getElementById('metric-pool');
    if (poolEl) poolEl.textContent = poolText;

    const totalRcvd = formatBytes(overview.total_bytes_rcvd || 0);
    const totalSent = formatBytes(overview.total_bytes_sent || 0);
    const rxSpeed = formatSpeed(overview.total_rx_speed_bps || 0);
    const txSpeed = formatSpeed(overview.total_tx_speed_bps || 0);

    const rxSpeedEl = document.getElementById('metric-rx-speed');
    const txSpeedEl = document.getElementById('metric-tx-speed');
    const rxTotalEl = document.getElementById('metric-rx-total');
    const txTotalEl = document.getElementById('metric-tx-total');

    if (rxSpeedEl) rxSpeedEl.textContent = rxSpeed;
    if (txSpeedEl) txSpeedEl.textContent = txSpeed;
    if (rxTotalEl) rxTotalEl.textContent = `${totalRcvd} total`;
    if (txTotalEl) txTotalEl.textContent = `${totalSent} total`;
}

export function renderPeersOverview(peers) {
    const tbody = document.getElementById('overview-peers-table');
    if (!tbody) return;
    tbody.innerHTML = '';

    if (peers.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align: center; color: var(--text-muted); padding: 2rem;">No WireGuard peers configured yet. Click "Add Client Peer" or "Add Site Tunnel" to get started.</td></tr>';
        return;
    }

    peers.forEach(peer => {
        const tr = document.createElement('tr');
        const badgeClass = peer.peer_type === 'client' ? 'green' : 'purple';
        const hs = formatHandshake(peer.last_handshake);
        const rcvd = formatBytes(peer.bytes_rcvd);
        const sent = formatBytes(peer.bytes_sent);
        const rxSp = formatSpeed(peer.rx_speed_bps);
        const txSp = formatSpeed(peer.tx_speed_bps);
        const mutedTag = peer.notifications_muted
            ? ' <span title="Webhook alerts muted" style="font-size: 0.78rem; color: #fbbf24;">🔕</span>'
            : '';

        tr.innerHTML = `
            <td>
                <strong>${escapeHtml(peer.name)}</strong>${mutedTag}
                <div style="font-size: 0.75rem; color: var(--text-dim); font-family: var(--font-mono);">${peer.public_key.substring(0, 16)}...</div>
            </td>
            <td><span class="metric-badge ${badgeClass}">${peer.peer_type}</span></td>
            <td><code style="color: var(--accent-cyan); font-family: var(--font-mono);">${escapeHtml(peer.allowed_ips)}</code></td>
            <td><span class="metric-badge ${hs.class}">${hs.text}</span></td>
            <td style="font-family: var(--font-mono); font-size: 0.85rem;">
                <span style="color: var(--accent-green);">↓ ${rcvd}</span> / <span style="color: var(--accent-purple);">↑ ${sent}</span>
            </td>
            <td style="font-family: var(--font-mono); font-size: 0.85rem;">
                ${(peer.rx_speed_bps > 0 || peer.tx_speed_bps > 0) ? `<span style="color: var(--accent-green); font-weight: 600;">⚡ ↓ ${rxSp} ↑ ${txSp}</span>` : '<span style="color: var(--text-dim);">Idle</span>'}
            </td>
        `;
        tbody.appendChild(tr);
    });
}

export function setSiteViewMode(mode, triggerRender = true) {
    state.siteViewMode = mode;
    localStorage.setItem('wgui_site_view_mode', mode);
    const gridBtn = document.getElementById('site-view-grid-btn');
    const tableBtn = document.getElementById('site-view-table-btn');
    const gridContainer = document.getElementById('sites-grid');
    const tableContainer = document.getElementById('sites-table-container');

    if (gridBtn) gridBtn.classList.toggle('active', mode === 'grid');
    if (tableBtn) tableBtn.classList.toggle('active', mode === 'table');
    if (gridContainer) gridContainer.style.display = mode === 'grid' ? 'grid' : 'none';
    if (tableContainer) tableContainer.style.display = mode === 'table' ? 'block' : 'none';

    if (triggerRender && state.currentPeers.length > 0) {
        renderSites(state.currentPeers);
    }
}

export function setClientViewMode(mode, triggerRender = true) {
    state.clientViewMode = mode;
    localStorage.setItem('wgui_client_view_mode', mode);
    const gridBtn = document.getElementById('client-view-grid-btn');
    const tableBtn = document.getElementById('client-view-table-btn');
    const gridContainer = document.getElementById('clients-grid');
    const tableContainer = document.getElementById('clients-table-container');

    if (gridBtn) gridBtn.classList.toggle('active', mode === 'grid');
    if (tableBtn) tableBtn.classList.toggle('active', mode === 'table');
    if (gridContainer) gridContainer.style.display = mode === 'grid' ? 'grid' : 'none';
    if (tableContainer) tableContainer.style.display = mode === 'table' ? 'block' : 'none';

    if (triggerRender && state.currentPeers.length > 0) {
        renderClients(state.currentPeers);
    }
}

export function changeSiteSort(val) {
    state.siteSortOrder = val;
    localStorage.setItem('wgui_site_sort', val);
    renderSites(state.currentPeers);
}

export function changeClientSort(val) {
    state.clientSortOrder = val;
    localStorage.setItem('wgui_client_sort', val);
    renderClients(state.currentPeers);
}

export function filterSites() {
    renderSites(state.currentPeers);
}

export function filterClients() {
    renderClients(state.currentPeers);
}

function getSortedAndFilteredPeers(peers, type, searchInputId, sortMode, storageKey) {
    let list = peers.filter(p => p.peer_type === type);

    const input = document.getElementById(searchInputId);
    if (input && input.value && input.value.trim()) {
        const q = input.value.trim().toLowerCase();
        list = list.filter(p =>
            (p.name && p.name.toLowerCase().includes(q)) ||
            (p.allowed_ips && p.allowed_ips.toLowerCase().includes(q)) ||
            (p.endpoint && p.endpoint.toLowerCase().includes(q)) ||
            (p.public_key && p.public_key.toLowerCase().includes(q)) ||
            (p.notes && p.notes.toLowerCase().includes(q)),
        );
    }

    if (sortMode === 'custom') {
        let customOrder = [];
        try {
            const raw = localStorage.getItem(storageKey);
            if (raw) customOrder = JSON.parse(raw);
        } catch {}
        if (Array.isArray(customOrder) && customOrder.length > 0) {
            list.sort((a, b) => {
                const idxA = customOrder.indexOf(a.id);
                const idxB = customOrder.indexOf(b.id);
                if (idxA !== -1 && idxB !== -1) return idxA - idxB;
                if (idxA !== -1) return -1;
                if (idxB !== -1) return 1;
                return (b.created_at || 0) - (a.created_at || 0);
            });
        }
    } else if (sortMode === 'name_asc') {
        list.sort((a, b) => (a.name || '').localeCompare(b.name || '', undefined, { sensitivity: 'base', numeric: true }));
    } else if (sortMode === 'name_desc') {
        list.sort((a, b) => (b.name || '').localeCompare(a.name || '', undefined, { sensitivity: 'base', numeric: true }));
    } else if (sortMode === 'status') {
        list.sort((a, b) => {
            const nowSec = Math.floor(Date.now() / 1000);
            const aActive = a.enabled && a.last_handshake && (nowSec - a.last_handshake) < 180 ? 1 : 0;
            const bActive = b.enabled && b.last_handshake && (nowSec - b.last_handshake) < 180 ? 1 : 0;
            if (bActive !== aActive) return bActive - aActive;
            return (b.enabled ? 1 : 0) - (a.enabled ? 1 : 0);
        });
    } else if (sortMode === 'latency') {
        list.sort((a, b) => {
            const latA = a.ping_latency_ms != null ? a.ping_latency_ms : 999999;
            const latB = b.ping_latency_ms != null ? b.ping_latency_ms : 999999;
            return latA - latB;
        });
    } else if (sortMode === 'speed') {
        list.sort((a, b) => ((b.rx_speed_bps || 0) + (b.tx_speed_bps || 0)) - ((a.rx_speed_bps || 0) + (a.tx_speed_bps || 0)));
    } else if (sortMode === 'traffic') {
        list.sort((a, b) => ((b.bytes_rcvd || 0) + (b.bytes_sent || 0)) - ((a.bytes_rcvd || 0) + (a.bytes_sent || 0)));
    }

    return list;
}

function handleReorderDrop(draggedId, targetId, storageKey, type) {
    if (!draggedId || !targetId || draggedId === targetId) return;

    const currentList = state.currentPeers.filter(p => p.peer_type === type);
    let customOrder = [];
    try {
        const raw = localStorage.getItem(storageKey);
        if (raw) customOrder = JSON.parse(raw);
    } catch {}

    if (!Array.isArray(customOrder) || customOrder.length === 0) {
        customOrder = currentList.map(p => p.id);
    } else {
        currentList.forEach(p => {
            if (!customOrder.includes(p.id)) customOrder.push(p.id);
        });
    }

    const fromIndex = customOrder.indexOf(draggedId);
    const toIndex = customOrder.indexOf(targetId);

    if (fromIndex !== -1 && toIndex !== -1) {
        customOrder.splice(fromIndex, 1);
        customOrder.splice(toIndex, 0, draggedId);
        localStorage.setItem(storageKey, JSON.stringify(customOrder));

        if (type === 'site_to_site') {
            state.siteSortOrder = 'custom';
            localStorage.setItem('wgui_site_sort', 'custom');
            const sel = document.getElementById('site-sort-select');
            if (sel) sel.value = 'custom';
            renderSites(state.currentPeers);
        } else {
            state.clientSortOrder = 'custom';
            localStorage.setItem('wgui_client_sort', 'custom');
            const sel = document.getElementById('client-sort-select');
            if (sel) sel.value = 'custom';
            renderClients(state.currentPeers);
        }
        showToast('Arrangement order updated!', 'success');
    }
}

function attachDragEvents(element, peerId, storageKey, type) {
    element.setAttribute('draggable', 'true');
    element.dataset.peerId = peerId;

    element.addEventListener('dragstart', (e) => {
        state.isDraggingActive = true;
        e.dataTransfer.setData('text/plain', peerId);
        e.dataTransfer.effectAllowed = 'move';
        element.classList.add('is-dragging');
    });

    element.addEventListener('dragover', (e) => {
        e.preventDefault();
        e.dataTransfer.dropEffect = 'move';
        if (!element.classList.contains('is-dragging')) {
            element.classList.add('drag-over');
        }
    });

    element.addEventListener('dragleave', () => {
        element.classList.remove('drag-over');
    });

    element.addEventListener('drop', (e) => {
        e.preventDefault();
        element.classList.remove('drag-over');
        const draggedId = e.dataTransfer.getData('text/plain');
        handleReorderDrop(draggedId, peerId, storageKey, type);
    });

    element.addEventListener('dragend', () => {
        state.isDraggingActive = false;
        document.querySelectorAll('.peer-card, .data-table tr').forEach(el => {
            el.classList.remove('is-dragging', 'drag-over');
        });
    });
}

export function renderClients(peers) {
    const grid = document.getElementById('clients-grid');
    const tableBody = document.getElementById('clients-table-body');
    const clients = getSortedAndFilteredPeers(peers, 'client', 'client-search', state.clientSortOrder, 'wgui_clients_order');

    if (grid) grid.innerHTML = '';
    if (tableBody) tableBody.innerHTML = '';

    if (clients.length === 0) {
        if (grid) grid.innerHTML = '<div style="grid-column: 1/-1; text-align: center; color: var(--text-muted); padding: 3rem;">No client devices found matching filter.</div>';
        if (tableBody) tableBody.innerHTML = '<tr><td colspan="9" style="text-align: center; color: var(--text-muted); padding: 2rem;">No client devices found.</td></tr>';
        return;
    }

    clients.forEach(peer => {
        const hs = formatHandshake(peer.last_handshake);
        const rcvd = formatBytes(peer.bytes_rcvd);
        const sent = formatBytes(peer.bytes_sent);
        const rxSp = formatSpeed(peer.rx_speed_bps);
        const txSp = formatSpeed(peer.tx_speed_bps);
        const lat = formatLatency(peer.ping_latency_ms);
        const lastStHtml = formatLastSpeedtestHtml(peer);
        const muteIcon = peer.notifications_muted ? '🔕' : '🔔';
        const muteTitle = peer.notifications_muted ? 'Notifications muted (click to unmute)' : 'Mute notifications for this client';
        const muteClass = peer.notifications_muted ? 'btn-muted' : '';

        if (grid) {
            const card = document.createElement('div');
            card.className = 'peer-card';
            attachDragEvents(card, peer.id, 'wgui_clients_order', 'client');

            card.innerHTML = `
                <div class="peer-card-header">
                    <div style="display: flex; align-items: flex-start; gap: 0.35rem;">
                        <span class="drag-handle" title="Drag to rearrange">⋮⋮</span>
                        <div>
                            <div class="peer-name">${escapeHtml(peer.name)}</div>
                            <div class="peer-sub">${escapeHtml(peer.allowed_ips)}</div>
                        </div>
                    </div>
                    <span class="peer-badge ${peer.enabled ? 'enabled' : 'disabled'}">${peer.enabled ? 'Active' : 'Disabled'}</span>
                </div>
                <div class="peer-details">
                    <div class="peer-detail-item">
                        <span>Handshake:</span>
                        <span class="metric-badge ${hs.class}">${hs.text}</span>
                    </div>
                    <div class="peer-detail-item">
                        <span>Ping Latency:</span>
                        <span>${lat}</span>
                    </div>
                    <div class="peer-detail-item">
                        <span>Data Transferred:</span>
                        <span class="val" style="font-family: var(--font-mono);"><span style="color: var(--accent-green);">↓ ${rcvd}</span> <span style="color: var(--accent-purple); margin-left: 0.25rem;">↑ ${sent}</span></span>
                    </div>
                    <div class="peer-detail-item">
                        <span>Transfer Speed:</span>
                        <span class="val" style="font-family: var(--font-mono);">${(peer.rx_speed_bps > 0 || peer.tx_speed_bps > 0) ? `<span style="color: var(--accent-green); font-weight:600;">⚡ ↓ ${rxSp} ↑ ${txSp}</span>` : '<span style="color: var(--text-dim);">0 B/s</span>'}</span>
                    </div>
                    ${lastStHtml ? `<div class="peer-detail-item"><span>Last Speedtest:</span><span class="val" style="font-family: var(--font-mono);">${lastStHtml}</span></div>` : ''}
                    <div class="peer-detail-item">
                        <span>Public Key:</span>
                        <span class="val" title="${escapeHtml(peer.public_key)}">${peer.public_key.substring(0, 12)}...</span>
                    </div>
                    ${peer.notes ? `<div class="peer-detail-item"><span>Notes:</span><span class="val">${escapeHtml(peer.notes)}</span></div>` : ''}
                </div>
                <div class="peer-actions">
                    <button type="button" class="btn btn-secondary btn-sm" onclick="openIperfModal('${peer.id}', '${escapeHtml(peer.name)}')" title="Run iPerf3 Speedtest">
                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon></svg>
                        <span>Speedtest</span>
                    </button>
                    <button type="button" class="btn btn-secondary btn-sm" onclick="showQrModal('${peer.id}', '${escapeHtml(peer.name)}')" title="View QR Code & Download Config">
                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"></rect><rect x="14" y="3" width="7" height="7"></rect><rect x="14" y="14" width="7" height="7"></rect><rect x="3" y="14" width="7" height="7"></rect></svg>
                        <span>QR & Conf</span>
                    </button>
                    <button type="button" class="btn btn-secondary btn-sm" onclick="copyClientConfigDirect('${peer.id}')" title="Copy raw client config to clipboard">
                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
                        <span>Copy</span>
                    </button>
                    <button type="button" class="btn btn-secondary btn-sm" onclick="openEditClientModal('${peer.id}')" title="Edit Peer Details">
                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"></path><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"></path></svg>
                        <span>Edit</span>
                    </button>
                    <button type="button" class="btn btn-secondary btn-sm ${muteClass}" onclick="togglePeerMute('${peer.id}')" title="${muteTitle}">
                        <span>${muteIcon}</span>
                    </button>
                    <button type="button" class="btn ${peer.enabled ? 'btn-toggle-active' : 'btn-toggle-paused'} btn-sm" onclick="togglePeer('${peer.id}')" title="${peer.enabled ? 'Disable tunnel' : 'Enable tunnel'}">
                        <span class="status-dot ${peer.enabled ? 'green' : 'amber'}" style="width: 6px; height: 6px;"></span>
                        <span>${peer.enabled ? 'Active' : 'Paused'}</span>
                    </button>
                    <button type="button" class="btn btn-danger-icon btn-sm" onclick="deletePeer('${peer.id}', '${escapeHtml(peer.name)}')" title="Delete Client Peer">
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
                    </button>
                </div>
            `;
            grid.appendChild(card);
        }

        if (tableBody) {
            const tr = document.createElement('tr');
            attachDragEvents(tr, peer.id, 'wgui_clients_order', 'client');

            tr.innerHTML = `
                <td><span class="drag-handle" title="Drag to rearrange">⋮⋮</span></td>
                <td>
                    <strong>${escapeHtml(peer.name)}</strong>
                    <span class="peer-badge ${peer.enabled ? 'enabled' : 'disabled'}" style="margin-left: 0.5rem; font-size: 0.65rem;">${peer.enabled ? 'Active' : 'Off'}</span>
                    ${peer.notes ? `<div style="font-size: 0.75rem; color: var(--text-muted);">${escapeHtml(peer.notes)}</div>` : ''}
                </td>
                <td><code style="color: var(--accent-cyan); font-family: var(--font-mono); font-size: 0.8rem;">${escapeHtml(peer.allowed_ips)}</code></td>
                <td><span class="metric-badge ${hs.class}">${hs.text}</span></td>
                <td>${lat}</td>
                <td style="font-family: var(--font-mono); font-size: 0.82rem;"><span style="color: var(--accent-green);">↓ ${rcvd}</span> <span style="color: var(--accent-purple);">↑ ${sent}</span></td>
                <td style="font-family: var(--font-mono); font-size: 0.82rem;">${(peer.rx_speed_bps > 0 || peer.tx_speed_bps > 0) ? `<span style="color: var(--accent-green); font-weight:600;">⚡ ↓ ${rxSp} ↑ ${txSp}</span>` : '<span style="color: var(--text-dim);">0 B/s</span>'}</td>
                <td><span style="font-family: var(--font-mono); font-size: 0.75rem; color: var(--text-muted);" title="${escapeHtml(peer.public_key)}">${peer.public_key.substring(0, 12)}...</span></td>
                <td style="white-space: nowrap;">
                    <button type="button" class="btn btn-secondary btn-sm" onclick="openIperfModal('${peer.id}', '${escapeHtml(peer.name)}')" title="Speedtest">⚡ Test</button>
                    <button type="button" class="btn btn-secondary btn-sm" onclick="showQrModal('${peer.id}', '${escapeHtml(peer.name)}')" title="QR Code">QR</button>
                    <button type="button" class="btn btn-secondary btn-sm" onclick="copyClientConfigDirect('${peer.id}')" title="Copy Conf">Copy</button>
                    <button type="button" class="btn btn-secondary btn-sm" onclick="openEditClientModal('${peer.id}')" title="Edit">Edit</button>
                    <button type="button" class="btn btn-secondary btn-sm ${muteClass}" onclick="togglePeerMute('${peer.id}')" title="${muteTitle}">${muteIcon}</button>
                    <button type="button" class="btn ${peer.enabled ? 'btn-toggle-active' : 'btn-toggle-paused'} btn-sm" onclick="togglePeer('${peer.id}')">${peer.enabled ? 'Active' : 'Paused'}</button>
                    <button type="button" class="btn btn-danger-icon btn-sm" onclick="deletePeer('${peer.id}', '${escapeHtml(peer.name)}')" title="Delete"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg></button>
                </td>
            `;
            tableBody.appendChild(tr);
        }
    });
}

export function renderSites(peers) {
    const grid = document.getElementById('sites-grid');
    const tableBody = document.getElementById('sites-table-body');
    const sites = getSortedAndFilteredPeers(peers, 'site_to_site', 'site-search', state.siteSortOrder, 'wgui_sites_order');

    if (grid) grid.innerHTML = '';
    if (tableBody) tableBody.innerHTML = '';

    if (sites.length === 0) {
        if (grid) grid.innerHTML = '<div style="grid-column: 1/-1; text-align: center; color: var(--text-muted); padding: 3rem;">No site-to-site tunnels found matching filter.</div>';
        if (tableBody) tableBody.innerHTML = '<tr><td colspan="10" style="text-align: center; color: var(--text-muted); padding: 2rem;">No site-to-site tunnels found.</td></tr>';
        return;
    }

    sites.forEach(peer => {
        const hs = formatHandshake(peer.last_handshake);
        const rcvd = formatBytes(peer.bytes_rcvd);
        const sent = formatBytes(peer.bytes_sent);
        const rxSp = formatSpeed(peer.rx_speed_bps);
        const txSp = formatSpeed(peer.tx_speed_bps);
        const lat = formatLatency(peer.ping_latency_ms);
        const lastStHtml = formatLastSpeedtestHtml(peer);
        const muteIcon = peer.notifications_muted ? '🔕' : '🔔';
        const muteTitle = peer.notifications_muted ? 'Notifications muted (click to unmute)' : 'Mute notifications for this tunnel';
        const muteClass = peer.notifications_muted ? 'btn-muted' : '';

        if (grid) {
            const card = document.createElement('div');
            card.className = 'peer-card';
            attachDragEvents(card, peer.id, 'wgui_sites_order', 'site_to_site');

            card.innerHTML = `
                <div class="peer-card-header">
                    <div style="display: flex; align-items: flex-start; gap: 0.35rem;">
                        <span class="drag-handle" title="Drag to rearrange sequence">⋮⋮</span>
                        <div>
                            <div class="peer-name">${escapeHtml(peer.name)}</div>
                            <div class="peer-type-label">Site-to-Site Gateway</div>
                        </div>
                    </div>
                    <div style="display: flex; gap: 0.4rem; align-items: center;">
                        <span class="peer-badge ${peer.enabled ? 'enabled' : 'disabled'}">${peer.enabled ? 'Active' : 'Off'}</span>
                        <span class="metric-badge ${hs.class}">${hs.text}</span>
                    </div>
                </div>
                <div class="peer-details">
                    <div class="peer-detail-item">
                        <span>Remote Endpoint:</span>
                        <span class="val" style="color: var(--accent-cyan); font-family: var(--font-mono);">${escapeHtml(peer.endpoint || 'Dynamic / Auto')}</span>
                    </div>
                    <div class="peer-detail-item">
                        <span>Subnet Routes:</span>
                        <span class="val" style="color: var(--accent-purple); font-family: var(--font-mono);">${escapeHtml(peer.allowed_ips)}</span>
                    </div>
                    <div class="peer-detail-item">
                        <span>Ping Latency:</span>
                        <span>${lat}</span>
                    </div>
                    <div class="peer-detail-item">
                        <span>Total Traffic:</span>
                        <span class="val" style="font-family: var(--font-mono);"><span style="color: var(--accent-green);">↓ ${rcvd}</span> <span style="color: var(--accent-purple); margin-left: 0.25rem;">↑ ${sent}</span></span>
                    </div>
                    <div class="peer-detail-item">
                        <span>Live Speed:</span>
                        <span class="val" style="font-family: var(--font-mono);">${(peer.rx_speed_bps > 0 || peer.tx_speed_bps > 0) ? `<span style="color: var(--accent-green); font-weight:600;">⚡ ↓ ${rxSp} ↑ ${txSp}</span>` : '<span style="color: var(--text-dim);">0 B/s</span>'}</span>
                    </div>
                    ${lastStHtml ? `<div class="peer-detail-item"><span>Last Speedtest:</span><span class="val" style="font-family: var(--font-mono);">${lastStHtml}</span></div>` : ''}
                    <div class="peer-detail-item">
                        <span>Remote Key:</span>
                        <span class="val" title="${escapeHtml(peer.public_key)}">${peer.public_key.substring(0, 14)}...</span>
                    </div>
                </div>
                <div class="peer-actions">
                    <button type="button" class="btn btn-secondary btn-sm" onclick="openIperfModal('${peer.id}', '${escapeHtml(peer.name)}')" title="Run iPerf3 Speedtest">
                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon></svg>
                        <span>Speedtest</span>
                    </button>
                    <button type="button" class="btn btn-primary btn-sm" onclick="showSiteSetupModal('${peer.id}')" title="Site Setup Assistant & Script">
                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"></polygon></svg>
                        <span>Setup Assistant</span>
                    </button>
                    <button type="button" class="btn btn-secondary btn-sm" onclick="openEditSiteModal('${peer.id}')" title="Edit Subnet Routes">
                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"></path><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"></path></svg>
                        <span>Edit</span>
                    </button>
                    <button type="button" class="btn btn-secondary btn-sm ${muteClass}" onclick="togglePeerMute('${peer.id}')" title="${muteTitle}">
                        <span>${muteIcon}</span>
                    </button>
                    <button type="button" class="btn ${peer.enabled ? 'btn-toggle-active' : 'btn-toggle-paused'} btn-sm" onclick="togglePeer('${peer.id}')" title="${peer.enabled ? 'Disable tunnel' : 'Enable tunnel'}">
                        <span class="status-dot ${peer.enabled ? 'green' : 'amber'}" style="width: 6px; height: 6px;"></span>
                        <span>${peer.enabled ? 'Active' : 'Paused'}</span>
                    </button>
                    <button type="button" class="btn btn-danger-icon btn-sm" onclick="deletePeer('${peer.id}', '${escapeHtml(peer.name)}')" title="Delete Site Tunnel">
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
                    </button>
                </div>
            `;
            grid.appendChild(card);
        }

        if (tableBody) {
            const tr = document.createElement('tr');
            attachDragEvents(tr, peer.id, 'wgui_sites_order', 'site_to_site');

            tr.innerHTML = `
                <td><span class="drag-handle" title="Drag to rearrange">⋮⋮</span></td>
                <td>
                    <strong>${escapeHtml(peer.name)}</strong>
                    <span class="peer-badge ${peer.enabled ? 'enabled' : 'disabled'}" style="margin-left: 0.5rem; font-size: 0.65rem;">${peer.enabled ? 'Online' : 'Off'}</span>
                </td>
                <td><span style="font-family: var(--font-mono); font-size: 0.8rem; color: var(--accent-cyan);">${escapeHtml(peer.endpoint || 'Dynamic')}</span></td>
                <td><code style="color: var(--accent-purple); font-family: var(--font-mono); font-size: 0.8rem;">${escapeHtml(peer.allowed_ips)}</code></td>
                <td><span class="metric-badge ${hs.class}">${hs.text}</span></td>
                <td>${lat}</td>
                <td style="font-family: var(--font-mono); font-size: 0.82rem;"><span style="color: var(--accent-green);">↓ ${rcvd}</span> <span style="color: var(--accent-purple);">↑ ${sent}</span></td>
                <td style="font-family: var(--font-mono); font-size: 0.82rem;">${(peer.rx_speed_bps > 0 || peer.tx_speed_bps > 0) ? `<span style="color: var(--accent-green); font-weight:600;">⚡ ↓ ${rxSp} ↑ ${txSp}</span>` : '<span style="color: var(--text-dim);">0 B/s</span>'}</td>
                <td><span style="font-family: var(--font-mono); font-size: 0.75rem; color: var(--text-muted);" title="${escapeHtml(peer.public_key)}">${peer.public_key.substring(0, 12)}...</span></td>
                <td style="white-space: nowrap;">
                    <button type="button" class="btn btn-secondary btn-sm" onclick="openIperfModal('${peer.id}', '${escapeHtml(peer.name)}')" title="Speedtest">⚡ Test</button>
                    <button type="button" class="btn btn-primary btn-sm" onclick="showSiteSetupModal('${peer.id}')" title="Setup Assistant">🚀 Setup</button>
                    <button type="button" class="btn btn-secondary btn-sm" onclick="openEditSiteModal('${peer.id}')" title="Edit">Edit</button>
                    <button type="button" class="btn btn-secondary btn-sm ${muteClass}" onclick="togglePeerMute('${peer.id}')" title="${muteTitle}">${muteIcon}</button>
                    <button type="button" class="btn ${peer.enabled ? 'btn-toggle-active' : 'btn-toggle-paused'} btn-sm" onclick="togglePeer('${peer.id}')">${peer.enabled ? 'Active' : 'Paused'}</button>
                    <button type="button" class="btn btn-danger-icon btn-sm" onclick="deletePeer('${peer.id}', '${escapeHtml(peer.name)}')" title="Delete"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg></button>
                </td>
            `;
            tableBody.appendChild(tr);
        }
    });
}

export function openEditClientModal(peerId) {
    const peer = state.currentPeers.find(p => p.id === peerId);
    if (!peer) return;

    document.getElementById('edit-client-id').value = peer.id;
    document.getElementById('edit-client-name-input').value = peer.name || '';
    document.getElementById('edit-client-pubkey-input').value = peer.public_key || '';
    const pskEl = document.getElementById('edit-client-psk-input');
    if (pskEl) {
        pskEl.value = '';
        pskEl.placeholder = peer.has_preshared_key
            ? '•••••••• (PSK saved — leave blank to keep)'
            : 'Base64 PSK or leave blank for none';
    }
    const clearEl = document.getElementById('edit-client-clear-psk');
    if (clearEl) clearEl.checked = false;
    const muteEl = document.getElementById('edit-client-mute-input');
    if (muteEl) muteEl.checked = !!peer.notifications_muted;

    document.getElementById('edit-client-ip-input').value = peer.allowed_ips || '';
    document.getElementById('edit-client-notes-input').value = peer.notes || '';

    document.getElementById('modal-edit-client').classList.add('active');
}

export async function submitEditClient(e) {
    e.preventDefault();
    const id = document.getElementById('edit-client-id').value;
    const name = document.getElementById('edit-client-name-input').value.trim();
    const public_key = document.getElementById('edit-client-pubkey-input').value.trim();
    const allowed_ips = document.getElementById('edit-client-ip-input').value.trim();
    const psk = document.getElementById('edit-client-psk-input').value.trim();
    const clear_preshared_key = document.getElementById('edit-client-clear-psk')?.checked || false;
    const notifications_muted = document.getElementById('edit-client-mute-input')?.checked || false;
    const notes = document.getElementById('edit-client-notes-input').value.trim() || null;

    const payload = {
        name,
        public_key,
        allowed_ips,
        endpoint: null,
        preshared_key: psk ? psk : null,
        clear_preshared_key,
        notifications_muted,
        persistent_keepalive: 25,
        notes,
    };

    try {
        const res = await apiFetch(`/api/peers/${id}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });

        if (res.ok) {
            closeModals();
            await loadDashboardData();
            showToast('Client peer updated and WireGuard synchronized!', 'success');
        } else {
            const msg = await extractErrorMessage(res, 'Failed to update client peer');
            showToast(msg, 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Connection error updating peer', 'error');
    }
}

export function openEditSiteModal(peerId) {
    const peer = state.currentPeers.find(p => p.id === peerId);
    if (!peer) return;

    document.getElementById('edit-site-id').value = peer.id;
    document.getElementById('edit-site-name-input').value = peer.name || '';
    document.getElementById('edit-site-pubkey-input').value = peer.public_key || '';
    const pskEl = document.getElementById('edit-site-psk-input');
    if (pskEl) {
        pskEl.value = '';
        pskEl.placeholder = peer.has_preshared_key
            ? '•••••••• (PSK saved — leave blank to keep)'
            : 'Optional WireGuard Preshared Key';
    }
    const clearEl = document.getElementById('edit-site-clear-psk');
    if (clearEl) clearEl.checked = false;
    const muteEl = document.getElementById('edit-site-mute-input');
    if (muteEl) muteEl.checked = !!peer.notifications_muted;

    document.getElementById('edit-site-subnets-input').value = peer.allowed_ips || '';
    document.getElementById('edit-site-endpoint-input').value = peer.endpoint || '';
    document.getElementById('edit-site-keepalive-input').value = peer.persistent_keepalive || 25;

    document.getElementById('modal-edit-site').classList.add('active');
}

export async function submitEditSite(e) {
    e.preventDefault();
    const id = document.getElementById('edit-site-id').value;
    const name = document.getElementById('edit-site-name-input').value.trim();
    const public_key = document.getElementById('edit-site-pubkey-input').value.trim();
    const allowed_ips = document.getElementById('edit-site-subnets-input').value.trim();
    const endpointStr = document.getElementById('edit-site-endpoint-input').value.trim();
    const psk = document.getElementById('edit-site-psk-input').value.trim();
    const clear_preshared_key = document.getElementById('edit-site-clear-psk')?.checked || false;
    const notifications_muted = document.getElementById('edit-site-mute-input')?.checked || false;
    const persistent_keepalive = parseInt(document.getElementById('edit-site-keepalive-input').value, 10) || 25;

    const payload = {
        name,
        public_key,
        allowed_ips,
        endpoint: endpointStr ? endpointStr : null,
        preshared_key: psk ? psk : null,
        clear_preshared_key,
        notifications_muted,
        persistent_keepalive,
        notes: null,
    };

    try {
        const res = await apiFetch(`/api/peers/${id}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });

        if (res.ok) {
            closeModals();
            await loadDashboardData();
            showToast(`Updated site tunnel: ${name}`, 'success');
        } else {
            const msg = await extractErrorMessage(res, 'Failed to update site-to-site tunnel');
            showToast(msg, 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Connection error updating tunnel', 'error');
    }
}

export function setIperfDirection(reverse) {
    state.iperfIsReverse = reverse;
    const upBtn = document.getElementById('iperf-dir-upload');
    const dnBtn = document.getElementById('iperf-dir-download');
    if (upBtn) upBtn.classList.toggle('active', !reverse);
    if (dnBtn) dnBtn.classList.toggle('active', reverse);
}

function formatRelativeAge(tsSec) {
    if (!tsSec) return '';
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - tsSec);
    if (diff < 60) return 'just now';
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
}

function formatLastSpeedtestHtml(peer) {
    if (!peer || !peer.last_speedtest_speed) return '';
    const dir = peer.last_speedtest_reverse ? '↓' : '↑';
    const dirTitle = peer.last_speedtest_reverse ? 'Download (Peer → Hub)' : 'Upload (Hub → Peer)';
    const age = formatRelativeAge(peer.last_speedtest_at);
    const title = `${dirTitle}${age ? ` · ${age}` : ''}`;
    return `<span style="color: #38bdf8; font-weight: 600;" title="${escapeHtml(title)}">⚡ ${dir} ${escapeHtml(peer.last_speedtest_speed)}</span>${age ? ` <span style="color: var(--text-muted); font-size: 0.85em;">(${escapeHtml(age)})</span>` : ''}`;
}

export function openIperfModal(peerId, showPeerSelector = false) {
    const peer = state.currentPeers.find(p => p.id === peerId);
    if (!peer) return;

    const selectRow = document.getElementById('iperf-peer-select-row');
    const selectEl = document.getElementById('iperf-peer-select');
    if (selectRow && selectEl) {
        if (showPeerSelector) {
            const candidates = state.currentPeers.filter(p => p.enabled);
            selectEl.innerHTML = candidates.map(p => {
                const ip = (p.allowed_ips.split(',')[0] || '').trim().split('/')[0];
                const tag = p.peer_type === 'site_to_site' ? 'Site' : 'Client';
                return `<option value="${escapeHtml(p.id)}" ${p.id === peer.id ? 'selected' : ''}>[${tag}] ${escapeHtml(p.name)} (${escapeHtml(ip)})</option>`;
            }).join('');
            selectRow.style.display = 'block';
        } else {
            selectRow.style.display = 'none';
        }
    }

    const rawIp = peer.allowed_ips.split(',').map(s => s.trim()).find(s => s.endsWith('/32')) || peer.allowed_ips.split(',')[0].trim();
    const cleanIp = rawIp.split('/')[0];

    document.getElementById('iperf-modal-title').textContent = `Speedtest: ${peer.name}`;
    document.getElementById('iperf-modal-subtitle').textContent = `Target Tunnel IP: ${cleanIp}`;
    document.getElementById('iperf-target-display').textContent = `${cleanIp} ${peer.endpoint ? `[${peer.endpoint}]` : ''}`;
    document.getElementById('iperf-peer-id').value = peer.id;
    document.getElementById('iperf-target-ip').value = cleanIp;

    if (peer.last_speedtest_speed) {
        const dir = peer.last_speedtest_reverse ? '↓ Peer → Hub' : '↑ Hub → Peer';
        const age = formatRelativeAge(peer.last_speedtest_at);
        document.getElementById('iperf-status-badge').textContent = `Last Result (${dir}${age ? ` · ${age}` : ''})`;
        document.getElementById('iperf-status-badge').style.background = 'rgba(56, 189, 248, 0.16)';
        document.getElementById('iperf-status-badge').style.color = '#38bdf8';
        document.getElementById('iperf-speed-val').textContent = peer.last_speedtest_speed;
        document.getElementById('iperf-retrans-val').textContent = peer.last_speedtest_retransmits != null ? `${peer.last_speedtest_retransmits} pkts` : '--';
    } else {
        document.getElementById('iperf-status-badge').textContent = 'Ready to Benchmark';
        document.getElementById('iperf-status-badge').style.background = 'rgba(99, 102, 241, 0.2)';
        document.getElementById('iperf-status-badge').style.color = 'var(--accent-blue)';
        document.getElementById('iperf-speed-val').textContent = '---';
        document.getElementById('iperf-retrans-val').textContent = '--';
    }
    document.getElementById('iperf-transferred-val').textContent = '--';
    document.getElementById('iperf-duration-val').textContent = '--';
    document.getElementById('iperf-progress-container').style.display = 'none';
    document.getElementById('iperf-progress-bar').style.width = '0%';
    document.getElementById('iperf-error-box').style.display = 'none';
    const diagBox = document.getElementById('iperf-diag-container');
    if (diagBox) diagBox.style.display = 'none';
    const mtuPanel = document.getElementById('mtu-optimize-panel');
    if (mtuPanel) mtuPanel.style.display = 'none';
    const mtuBtn = document.getElementById('mtu-optimize-btn');
    if (mtuBtn) {
        mtuBtn.disabled = false;
        mtuBtn.textContent = '🎯 Optimize MTU';
    }
    document.getElementById('iperf-start-btn').disabled = false;
    document.getElementById('iperf-start-btn').textContent = '⚡ Run Speedtest';

    document.getElementById('modal-iperf3').classList.add('active');
}

export function openMtuOptimizerFromSettings() {
    const enabledPeers = state.currentPeers.filter(p => p.enabled);
    const preferred = enabledPeers.find(p => p.peer_type === 'site_to_site' && p.last_handshake)
        || enabledPeers.find(p => p.peer_type === 'site_to_site')
        || enabledPeers[0];
    if (!preferred) {
        showToast('Add an active peer on this interface first to run the MTU sweep', 'error');
        return;
    }
    openIperfModal(preferred.id, true);
}

export function onIperfPeerSelectChange() {
    const selectEl = document.getElementById('iperf-peer-select');
    if (!selectEl || !selectEl.value) return;
    openIperfModal(selectEl.value, true);
}

let lastRecommendedMtu = null;

export async function startMtuOptimize() {
    const peerId = document.getElementById('iperf-peer-id')?.value;
    const targetIp = document.getElementById('iperf-target-ip')?.value;
    const port = parseInt(document.getElementById('iperf-port-input')?.value || '5201', 10);
    const reverse = document.getElementById('iperf-dir-download')?.classList.contains('active') || false;

    const btn = document.getElementById('mtu-optimize-btn');
    const startBtn = document.getElementById('iperf-start-btn');
    const panel = document.getElementById('mtu-optimize-panel');
    const reasonEl = document.getElementById('mtu-optimize-reason');
    const tableWrap = document.getElementById('mtu-optimize-table-wrap');
    const applyBtn = document.getElementById('mtu-apply-btn');

    if (!peerId) return;

    if (btn) {
        btn.disabled = true;
        btn.textContent = '⏳ Sweeping MTU...';
    }
    if (startBtn) startBtn.disabled = true;
    if (applyBtn) applyBtn.style.display = 'none';
    const errBox = document.getElementById('iperf-error-box');
    if (errBox) errBox.style.display = 'none';
    const diagBox = document.getElementById('iperf-diag-container');
    if (diagBox) diagBox.style.display = 'none';
    if (panel) panel.style.display = 'block';
    if (reasonEl) reasonEl.textContent = 'Running PMTU discovery (ping -M do) and iperf3 MSS sweep... (~15s)';
    if (tableWrap) tableWrap.innerHTML = '';

    try {
        const res = await apiFetch(`/api/peers/${encodeURIComponent(peerId)}/optimize-mtu`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                target_ip: targetIp || null,
                port: port || 5201,
                duration: 3,
                reverse,
            }),
        });
        const data = await res.json();
        if (!res.ok) {
            if (reasonEl) reasonEl.textContent = data.error || 'MTU optimization failed';
            return;
        }

        lastRecommendedMtu = data.recommended_mtu;
        if (reasonEl) {
            reasonEl.textContent = data.reason || '';
        }

        if (applyBtn && data.recommended_mtu) {
            applyBtn.textContent = `✅ Apply MTU ${data.recommended_mtu}`;
            applyBtn.style.display = 'inline-flex';
        }

        if (tableWrap && Array.isArray(data.results)) {
            const rows = data.results.map(r => {
                const isBest = data.iperf_available && r.success && r.mtu === data.recommended_mtu;
                const rowStyle = isBest ? 'background: rgba(16, 185, 129, 0.12);' : '';
                const badge = isBest
                    ? '<span style="color: #34d399; font-weight: 600;">★ Best</span>'
                    : (r.success ? '<span style="color: var(--text-muted);">OK</span>' : '<span style="color: #f87171;">Failed</span>');
                return `<tr style="${rowStyle} border-bottom: 1px solid rgba(255,255,255,0.06);">
                    <td style="padding: 0.45rem 0.6rem; font-family: var(--font-mono); font-weight: 600;">${escapeHtml(String(r.mtu))}</td>
                    <td style="padding: 0.45rem 0.6rem; font-family: var(--font-mono); color: var(--text-muted);">${escapeHtml(String(r.mss))}</td>
                    <td style="padding: 0.45rem 0.6rem; font-family: var(--font-mono); font-weight: 600; color: #38bdf8;">${escapeHtml(r.formatted_speed)}</td>
                    <td style="padding: 0.45rem 0.6rem; font-family: var(--font-mono);">${r.retransmits !== null && r.retransmits !== undefined ? escapeHtml(String(r.retransmits)) : '--'}</td>
                    <td style="padding: 0.45rem 0.6rem;">${badge}</td>
                </tr>`;
            }).join('');

            tableWrap.innerHTML = `<table style="width: 100%; border-collapse: collapse; font-size: 0.82rem; text-align: left;">
                <thead>
                    <tr style="border-bottom: 1px solid rgba(255,255,255,0.12); color: var(--text-muted); font-size: 0.75rem; text-transform: uppercase;">
                        <th style="padding: 0.4rem 0.6rem;">MTU</th>
                        <th style="padding: 0.4rem 0.6rem;">TCP MSS</th>
                        <th style="padding: 0.4rem 0.6rem;">Throughput</th>
                        <th style="padding: 0.4rem 0.6rem;">Retransmits</th>
                        <th style="padding: 0.4rem 0.6rem;">Result</th>
                    </tr>
                </thead>
                <tbody>${rows}</tbody>
            </table>`;
        }

        if (!data.iperf_available && data.diagnostics) {
            renderIperfDiagnostics(data.diagnostics);
        } else if (data.iperf_available) {
            await loadDashboardData();
        }
    } catch (err) {
        console.error(err);
        if (reasonEl) reasonEl.textContent = 'Network error running MTU sweep';
    } finally {
        if (btn) {
            btn.disabled = false;
            btn.textContent = '🎯 Optimize MTU';
        }
        if (startBtn) startBtn.disabled = false;
    }
}

export async function applyOptimizedMtu() {
    if (!lastRecommendedMtu) return;
    const ifaceId = state.currentInterfaceId || 'wg0';
    const applyBtn = document.getElementById('mtu-apply-btn');
    if (applyBtn) {
        applyBtn.disabled = true;
        applyBtn.textContent = '⏳ Applying...';
    }

    try {
        const getRes = await apiFetch(`/api/interfaces/${encodeURIComponent(ifaceId)}`);
        if (!getRes.ok) {
            showToast('Failed to load interface settings', 'error');
            return;
        }
        const iface = await getRes.json();
        const putRes = await apiFetch(`/api/interfaces/${encodeURIComponent(ifaceId)}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                name: iface.name,
                public_key: iface.public_key,
                gateway_endpoint: iface.gateway_endpoint,
                hub_subnets: iface.hub_subnets,
                listen_port: iface.listen_port,
                address_pool: iface.address_pool,
                address_pool_v6: iface.address_pool_v6,
                dns: iface.dns,
                dns_v6: iface.dns_v6,
                post_up: iface.post_up,
                post_down: iface.post_down,
                mtu: lastRecommendedMtu,
                mss_clamping: iface.mss_clamping,
                webhook_url: iface.webhook_url,
            }),
        });
        if (putRes.ok) {
            const mtuInput = document.getElementById('setting-mtu');
            if (mtuInput) mtuInput.value = lastRecommendedMtu;
            showToast(`✅ Applied MTU ${lastRecommendedMtu} to ${ifaceId} & synced kernel!`, 'success');
            await loadDashboardData();
        } else {
            const err = await putRes.json().catch(() => ({}));
            showToast(err.error || 'Failed to apply MTU', 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Error applying MTU', 'error');
    } finally {
        if (applyBtn) {
            applyBtn.disabled = false;
            applyBtn.textContent = `✅ Apply MTU ${lastRecommendedMtu}`;
        }
    }
}

function renderIperfDiagnostics(diags) {
    const container = document.getElementById('iperf-diag-container');
    if (!container || !diags) return;

    container.style.display = 'block';

    const routeVal = document.getElementById('iperf-diag-route-val');
    const pingVal = document.getElementById('iperf-diag-ping-val');
    const portVal = document.getElementById('iperf-diag-port-val');
    const recomBox = document.getElementById('iperf-diag-recom');
    const fixBox = document.getElementById('iperf-diag-fix-box');
    const fixText = document.getElementById('iperf-diag-fix-text');
    const peerCmdText = document.getElementById('iperf-diag-peer-cmd-text');

    if (routeVal) {
        if (diags.route_info && diags.route_info.includes('dev wg')) {
            const m = diags.route_info.match(/dev\s+([A-Za-z0-9_-]+)/);
            const ifaceName = m ? m[1] : state.currentInterfaceId;
            routeVal.innerHTML = `<span style="color: var(--accent-green);">✅ Active via ${escapeHtml(ifaceName)}</span>`;
        } else if (diags.route_info) {
            routeVal.innerHTML = `<span style="color: var(--accent-cyan); font-size: 0.7rem;">${escapeHtml(diags.route_info.split('\n')[0].substring(0, 20))}</span>`;
        } else {
            routeVal.innerHTML = '<span style="color: var(--accent-red);">🔴 No Route</span>';
        }
    }

    if (pingVal) {
        if (diags.ping_reachable) {
            pingVal.innerHTML = `<span style="color: var(--accent-green);">🟢 ${diags.ping_rtt_ms != null ? `${diags.ping_rtt_ms.toFixed(1)} ms` : 'Reachable'}</span>`;
        } else {
            pingVal.innerHTML = '<span style="color: var(--accent-red);">🔴 Timeout</span>';
        }
    }

    if (portVal) {
        if (diags.tcp_port_open) {
            portVal.innerHTML = '<span style="color: var(--accent-green);">🟢 Listening</span>';
        } else {
            portVal.innerHTML = '<span style="color: var(--accent-red);">🔴 Closed / Filtered</span>';
        }
    }

    if (recomBox) {
        recomBox.textContent = diags.recommendation || 'Please verify remote firewall and iperf3 server daemon status.';
    }

    if (fixBox && fixText) {
        if (diags.remote_fix_command) {
            fixText.value = diags.remote_fix_command;
            fixBox.style.display = 'block';
        } else {
            fixBox.style.display = 'none';
        }
    }

    if (peerCmdText) {
        const hubIp = diags.hub_tunnel_ip || '10.100.90.2';
        peerCmdText.textContent = `iperf3 -c ${hubIp} -p 5201 -t 5`;
    }
}

export async function copyIperfFixCommand() {
    const el = document.getElementById('iperf-diag-fix-text');
    if (el) {
        if (el.select) el.select();
        const text = el.value || el.textContent;
        const copied = await copyToClipboard(text);
        if (copied) {
            showToast('1-Line Remote Fix Command copied! Paste into remote SSH terminal.', 'success');
        } else {
            showToast('Selected command text - press Ctrl+C to copy!', 'info');
        }
    }
}

export async function copyIperfPeerTestCommand() {
    const el = document.getElementById('iperf-diag-peer-cmd-text');
    if (el) {
        const text = el.textContent || el.innerText;
        const copied = await copyToClipboard(text);
        if (copied) {
            showToast('Peer-to-Hub test command copied! Run on remote machine.', 'success');
        } else {
            showToast('Command ready for manual copy', 'info');
        }
    }
}

export async function startIperfTest() {
    const peerId = document.getElementById('iperf-peer-id').value;
    const targetIp = document.getElementById('iperf-target-ip').value;
    const port = parseInt(document.getElementById('iperf-port-input').value, 10) || 5201;
    const duration = parseInt(document.getElementById('iperf-duration-select').value, 10) || 5;
    const parallel = parseInt(document.getElementById('iperf-parallel-select').value, 10) || 1;

    const startBtn = document.getElementById('iperf-start-btn');
    const badge = document.getElementById('iperf-status-badge');
    const speedVal = document.getElementById('iperf-speed-val');
    const progressContainer = document.getElementById('iperf-progress-container');
    const progressBar = document.getElementById('iperf-progress-bar');
    const errorBox = document.getElementById('iperf-error-box');
    const diagContainer = document.getElementById('iperf-diag-container');

    startBtn.disabled = true;
    startBtn.textContent = '⏳ Running Test...';
    badge.textContent = `Benchmarking (${duration}s ${state.iperfIsReverse ? 'Download' : 'Upload'})...`;
    badge.style.background = 'rgba(56, 189, 248, 0.2)';
    badge.style.color = 'var(--accent-cyan)';
    speedVal.textContent = 'Testing...';
    errorBox.style.display = 'none';
    if (diagContainer) diagContainer.style.display = 'none';

    progressContainer.style.display = 'block';
    progressBar.style.width = '10%';

    const progressTimer = setInterval(() => {
        const currentW = parseFloat(progressBar.style.width) || 10;
        if (currentW < 90) {
            progressBar.style.width = `${currentW + (80 / (duration * 10))}%`;
        }
    }, 100);

    const payload = {
        target_ip: targetIp,
        port,
        duration,
        reverse: state.iperfIsReverse,
        parallel,
    };

    try {
        const url = peerId ? `/api/peers/${peerId}/iperf3` : '/api/iperf3/run';
        const res = await apiFetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });

        clearInterval(progressTimer);
        progressBar.style.width = '100%';

        if (res.ok) {
            const data = await res.json();
            if (data.success) {
                badge.textContent = '✅ Benchmark Complete';
                badge.style.background = 'rgba(16, 185, 129, 0.2)';
                badge.style.color = 'var(--accent-green)';
                speedVal.textContent = data.formatted_speed;
                document.getElementById('iperf-transferred-val').textContent = formatBytes(data.bytes_transferred);
                document.getElementById('iperf-retrans-val').textContent = data.retransmits != null ? `${data.retransmits} pkts` : '0';
                document.getElementById('iperf-duration-val').textContent = `${data.duration_seconds.toFixed(2)}s`;
                showToast(`Throughput result: ${data.formatted_speed}`, 'success');
                await loadDashboardData();
            } else {
                badge.textContent = '❌ Test Failed';
                badge.style.background = 'rgba(239, 68, 68, 0.2)';
                badge.style.color = 'var(--accent-red)';
                speedVal.textContent = '0 Mbps';
                errorBox.textContent = `Error: ${data.error || 'Connection refused or host unreachable'}`;
                errorBox.style.display = 'block';
                if (data.diagnostics) {
                    renderIperfDiagnostics(data.diagnostics);
                }
                showToast('iperf3 benchmark failed — see diagnostic breakdown below', 'error');
            }
        } else {
            const msg = await extractErrorMessage(res, 'Internal API error executing iperf3 benchmark.');
            badge.textContent = '❌ Server Error';
            badge.style.background = 'rgba(239, 68, 68, 0.2)';
            badge.style.color = 'var(--accent-red)';
            speedVal.textContent = 'Failed';
            errorBox.textContent = msg;
            errorBox.style.display = 'block';
        }
    } catch (err) {
        clearInterval(progressTimer);
        console.error(err);
        badge.textContent = '❌ Connection Error';
        badge.style.background = 'rgba(239, 68, 68, 0.2)';
        badge.style.color = 'var(--accent-red)';
        speedVal.textContent = 'Error';
        errorBox.textContent = `Network exception: ${err.message}`;
        errorBox.style.display = 'block';
    } finally {
        startBtn.disabled = false;
        startBtn.textContent = '⚡ Run Speedtest Again';
    }
}

export async function copyRemoteProbeCmd() {
    const el = document.getElementById('probe-cmd-text');
    if (el) {
        if (el.select) el.select();
        const text = el.value || el.textContent;
        const copied = await copyToClipboard(text);
        if (copied) {
            showToast('Remote host probe command copied! Paste into SSH on remote machine.', 'success');
        } else {
            showToast('Selected command text - press Ctrl+C to copy!', 'info');
        }
    }
}

export async function showSiteSetupModal(peerId) {
    try {
        const res = await apiFetch(`/api/peers/${peerId}/site-config`);
        if (res.ok) {
            const data = await res.json();
            document.getElementById('site-setup-title').textContent = `🚀 Remote Gateway Setup: ${data.peer_name}`;
            document.getElementById('site-bootstrap-text').value = data.bootstrap_cmd;
            document.getElementById('site-config-text').value = data.remote_config;
            document.getElementById('modal-site-setup').classList.add('active');
        }
    } catch (err) {
        console.error(err);
        showToast('Failed to generate site setup config', 'error');
    }
}

export async function copySiteBootstrapCmd() {
    const el = document.getElementById('site-bootstrap-text');
    if (el && el.value) {
        const copied = await copyToClipboard(el.value);
        if (copied) {
            showToast('1-Line Remote Setup script copied! Paste into SSH on remote router.', 'success');
        }
    }
}

export async function copySiteConfigText() {
    const el = document.getElementById('site-config-text');
    if (el && el.value) {
        const copied = await copyToClipboard(el.value);
        if (copied) {
            showToast('Raw /etc/wireguard/wg0.conf config copied to clipboard!', 'success');
        }
    }
}

export function populateInterfaceDropdown(selectId) {
    const sel = document.getElementById(selectId);
    if (!sel) return;
    sel.innerHTML = '';
    state.currentInterfaces.forEach(iface => {
        const opt = document.createElement('option');
        opt.value = iface.id;
        opt.textContent = `🛡️ ${iface.id} — ${iface.name} (Port: ${iface.listen_port})`;
        if (iface.id === state.currentInterfaceId) {
            opt.selected = true;
        }
        sel.appendChild(opt);
    });
}

export function openNewClientModal() {
    populateInterfaceDropdown('client-interface-select');

    const iface = state.currentInterfaces.find(i => i.id === state.currentInterfaceId);
    if (iface && iface.address_pool) {
        const base = iface.address_pool.split('/')[0];
        const parts = base.split('.');
        if (parts.length === 4) {
            const prefix = `${parts[0]}.${parts[1]}.${parts[2]}`;
            const existingLastOctets = new Set();
            (state.allPeersCache || []).filter(p => p.interface_id === state.currentInterfaceId).forEach(p => {
                const pIp = (p.allowed_ips || '').split('/')[0].split(',')[0].trim();
                const pParts = pIp.split('.');
                if (pParts.length === 4 && pParts[0] === parts[0] && pParts[1] === parts[1] && pParts[2] === parts[2]) {
                    existingLastOctets.add(parseInt(pParts[3], 10));
                }
            });
            let nextNum = 2;
            while (existingLastOctets.has(nextNum) && nextNum < 254) {
                nextNum++;
            }
            const ipInput = document.getElementById('client-ip-input');
            if (ipInput) {
                ipInput.placeholder = `${prefix}.${nextNum}/32`;
            }
        }
    }

    document.getElementById('modal-client').classList.add('active');
}

export async function openNewSiteModal() {
    populateInterfaceDropdown('site-interface-select');
    document.getElementById('modal-site').classList.add('active');
    try {
        const targetIface = document.getElementById('site-interface-select')?.value || state.currentInterfaceId;
        const res = await apiFetch(`/api/peers/site/probe-command?interface_id=${encodeURIComponent(targetIface)}`);
        if (res.ok) {
            const data = await res.json();
            const probeEl = document.getElementById('probe-cmd-text');
            if (probeEl && data.probe_cmd) {
                probeEl.value = data.probe_cmd;
            }
            const subnetsInput = document.getElementById('site-subnets-input');
            if (subnetsInput && data.next_ip) {
                subnetsInput.placeholder = `${data.next_ip}, 192.168.10.0/24`;
            }
        }
    } catch (err) {
        console.error('Error fetching site probe command:', err);
    }
}

export async function submitNewClient(e) {
    e.preventDefault();
    const pskVal = document.getElementById('client-psk-input')?.value.trim() || null;
    const generatePsk = document.getElementById('client-generate-psk')?.checked || false;
    const pubKeyVal = document.getElementById('client-pubkey-input')?.value.trim() || null;
    const targetIface = document.getElementById('client-interface-select')?.value || state.currentInterfaceId;

    const payload = {
        name: document.getElementById('client-name-input').value,
        interface_id: targetIface,
        public_key: pubKeyVal,
        preshared_key: pskVal,
        generate_psk: generatePsk,
        custom_ip: document.getElementById('client-ip-input').value || null,
        custom_ip_v6: document.getElementById('client-ipv6-input')?.value || null,
        notes: document.getElementById('client-notes-input').value || null,
    };

    try {
        const res = await apiFetch('/api/peers/client', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });

        if (res.ok) {
            const newPeer = await res.json();
            closeModals();
            if (state.currentInterfaceId !== targetIface && window.switchInterface) {
                window.switchInterface(targetIface);
            } else {
                loadDashboardData();
            }
            showQrModal(newPeer.id, newPeer.name);
            showToast(`Client peer ${newPeer.name} created on ${targetIface}!`, 'success');
        } else {
            const msg = await extractErrorMessage(res, 'Failed to create client peer');
            showToast(msg, 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Error creating client peer', 'error');
    }
}

export async function submitNewSite(e) {
    e.preventDefault();
    const psk = document.getElementById('site-psk-input').value.trim();
    const targetIface = document.getElementById('site-interface-select')?.value || state.currentInterfaceId;
    const payload = {
        name: document.getElementById('site-name-input').value,
        interface_id: targetIface,
        remote_public_key: document.getElementById('site-pubkey-input').value,
        remote_allowed_ips: document.getElementById('site-subnets-input').value,
        endpoint: document.getElementById('site-endpoint-input').value || null,
        preshared_key: psk || null,
        persistent_keepalive: parseInt(document.getElementById('site-keepalive-input').value, 10) || 25,
    };

    try {
        const res = await apiFetch('/api/peers/site', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });

        if (res.ok) {
            closeModals();
            if (state.currentInterfaceId !== targetIface && window.switchInterface) {
                window.switchInterface(targetIface);
            } else {
                loadDashboardData();
            }
            showToast(`Site tunnel created on ${targetIface}!`, 'success');
        } else {
            const msg = await extractErrorMessage(res, 'Failed to create site tunnel');
            showToast(msg, 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Error creating site tunnel', 'error');
    }
}

export async function showQrModal(peerId, peerName) {
    state.currentQrPeerId = peerId;
    try {
        const res = await apiFetch(`/api/peers/${peerId}/qr`);
        if (res.ok) {
            const data = await res.json();
            document.getElementById('qr-modal-title').textContent = `Client Profile: ${peerName}`;
            document.getElementById('qr-image').src = data.qr_svg_data_uri;
            document.getElementById('config-text').value = data.config_content;
            document.getElementById('modal-qr').classList.add('active');
        }
    } catch (err) {
        console.error(err);
    }
}

export function downloadCurrentClientConfig() {
    if (state.currentQrPeerId) {
        window.location.href = `/api/peers/${state.currentQrPeerId}/download`;
    }
}

export async function copyConfigText() {
    const textarea = document.getElementById('config-text');
    if (textarea && textarea.value) {
        const copied = await copyToClipboard(textarea.value);
        if (copied) {
            showToast('WireGuard client configuration copied to clipboard!', 'success');
        } else {
            showToast('Failed to copy config to clipboard', 'error');
        }
    }
}

export async function togglePeer(id) {
    try {
        const res = await apiFetch(`/api/peers/${id}/toggle`, { method: 'POST' });
        if (res.ok) {
            loadDashboardData();
        }
    } catch (err) {
        console.error(err);
    }
}

export async function togglePeerMute(id) {
    try {
        const res = await apiFetch(`/api/peers/${id}/mute`, { method: 'POST' });
        if (res.ok) {
            const updated = await res.json();
            showToast(
                updated.notifications_muted
                    ? `Muted webhook alerts for ${updated.name}`
                    : `Unmuted webhook alerts for ${updated.name}`,
                'info',
            );
            loadDashboardData();
        } else {
            const msg = await extractErrorMessage(res, 'Failed to toggle alert mute');
            showToast(msg, 'error');
        }
    } catch (err) {
        console.error(err);
    }
}

export async function deletePeer(id, name) {
    if (confirm(`Are you sure you want to remove peer "${name}"?`)) {
        try {
            const res = await apiFetch(`/api/peers/${id}`, { method: 'DELETE' });
            if (res.ok) {
                loadDashboardData();
            }
        } catch (err) {
            console.error(err);
        }
    }
}

export function exportServerConfig() {
    const ifaceId = state.currentInterfaceId || 'wg0';
    window.location.href = `/api/interfaces/${encodeURIComponent(ifaceId)}/export`;
}

export async function copyClientConfigDirect(peerId) {
    try {
        const res = await apiFetch(`/api/peers/${peerId}/download`);
        if (res.ok) {
            const text = await res.text();
            const copied = await copyToClipboard(text);
            if (copied) {
                showToast('Client configuration copied to clipboard!', 'success');
            } else {
                showToast('Failed to copy config to clipboard', 'error');
            }
        } else {
            showToast('Failed to fetch client config', 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Error copying config', 'error');
    }
}

export async function exportAllClients() {
    const clients = state.currentPeers.filter(p => p.peer_type === 'client');
    if (clients.length === 0) {
        showToast('No clients to export', 'error');
        return;
    }
    for (const client of clients) {
        const link = document.createElement('a');
        link.href = `/api/peers/${client.id}/download`;
        link.download = `${client.name.replace(/[^a-z0-9]/gi, '_').toLowerCase()}.conf`;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        await new Promise(r => setTimeout(r, 250));
    }
    showToast(`Exported ${clients.length} client configuration files`, 'success');
}
