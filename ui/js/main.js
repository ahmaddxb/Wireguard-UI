import { state, escapeHtml, showToast, copyToClipboard, closeModals } from './state.js';
import {
    apiFetch,
    checkAuthStatus,
    submitLogin as apiSubmitLogin,
    logoutUser,
    connectTelemetryStream,
    extractErrorMessage,
} from './api.js';
import { loadTopology } from './topology.js';
import {
    applyTelemetryToView,
    loadDashboardData,
    setSiteViewMode,
    setClientViewMode,
    changeSiteSort,
    changeClientSort,
    filterSites,
    filterClients,
    openEditClientModal,
    submitEditClient,
    openEditSiteModal,
    submitEditSite,
    setIperfDirection,
    openIperfModal,
    openMtuOptimizerFromSettings,
    onIperfPeerSelectChange,
    startMtuOptimize,
    applyOptimizedMtu,
    copyIperfFixCommand,
    copyIperfPeerTestCommand,
    startIperfTest,
    copyRemoteProbeCmd,
    showSiteSetupModal,
    copySiteBootstrapCmd,
    copySiteConfigText,
    openNewClientModal,
    openNewSiteModal,
    submitNewClient,
    submitNewSite,
    showQrModal,
    downloadCurrentClientConfig,
    copyConfigText,
    togglePeer,
    togglePeerMute,
    deletePeer,
    exportServerConfig,
    copyClientConfigDirect,
    exportAllClients,
} from './peers.js';
import {
    applySettingsToForm,
    loadSettings,
    saveInterfaceSettings,
    detectGatewayEndpoint,
    runInboundPortTest,
    copyPortTestCmd,
    refreshHubPublicIp,
    restartInterfaceService,
    detectHubSubnets,
    saveNotificationSettings,
    applyWebhookToAllInterfaces,
    sendTestNotification,
    switchSettingsPane,
    calculatePoolInspection,
    insertFirewallSnippet,
    clearFirewallScripts,
    derivePublicKeyFromPrivate,
    forceKernelSync,
    syncAllDriftedInterfaces,
    toggleDriftDetails,
    previewCurrentInterfaceConfig,
    copyConfigPreviewText,
    saveAppPresets,
    loadAppPresets,
    setPresetMtu,
    setPresetDns,
    checkConfigDrift,
    loadDiagnostics,
    testRemoteSshConnection,
    loadBackupStats,
    downloadDatabaseBackup,
    pruneBandwidthHistory,
    loadAuditLogs,
} from './settings.js';

function initViewControls() {
    const siteSelect = document.getElementById('site-sort-select');
    if (siteSelect) siteSelect.value = state.siteSortOrder;
    const clientSelect = document.getElementById('client-sort-select');
    if (clientSelect) clientSelect.value = state.clientSortOrder;
    setSiteViewMode(state.siteViewMode, false);
    setClientViewMode(state.clientViewMode, false);
}

function initNavigation() {
    const navItems = document.querySelectorAll('.nav-item');
    navItems.forEach(item => {
        item.addEventListener('click', () => {
            const tabName = item.getAttribute('data-tab');
            switchTab(tabName);
        });
    });
}

function switchTab(tabName) {
    document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));

    const btn = document.querySelector(`.nav-item[data-tab="${tabName}"]`);
    let tab = document.getElementById(`tab-${tabName}`);
    if (!tab && tabName === 'sitetosite') {
        tab = document.getElementById('tab-sites');
    }
    if (!tab && tabName === 'sites') {
        tab = document.getElementById('tab-sites') || document.getElementById('tab-sitetosite');
    }
    if (!tab && tabName === 'notifications') {
        tab = document.getElementById('tab-settings');
    }
    const navBtn = btn || document.querySelector('.nav-item[data-tab="settings"]');

    if (tab) {
        if (navBtn) navBtn.classList.add('active');
        tab.classList.add('active');

        const titles = {
            overview: ['Overview Dashboard', 'System state, active connections & bandwidth telemetry'],
            clients: ['Client Device Peers', 'Roadwarrior clients with QR code profiles & auto IP allocation'],
            sites: ['Site-to-Site Tunnels', 'Gateway-to-gateway subnet routing & persistent keepalives'],
            sitetosite: ['Site-to-Site Tunnels', 'Gateway-to-gateway subnet routing & persistent keepalives'],
            topology: ['Visual Network Topology', 'Hub-and-spoke mesh visualizer across connected gateways and clients'],
            settings: ['Comprehensive Settings Hub', 'Multi-interface configuration, global presets, diagnostics and database maintenance'],
            notifications: ['Comprehensive Settings Hub', 'Multi-interface configuration, global presets, diagnostics and database maintenance'],
            audit: ['Audit Logs', 'History of peer additions, configuration changes and interface events'],
        };

        if (titles[tabName]) {
            document.getElementById('page-title').textContent = titles[tabName][0];
            document.getElementById('page-subtitle').textContent = titles[tabName][1];
        }

        if (tabName === 'topology') loadTopology();
        if (tabName === 'settings') loadSettings();
        if (tabName === 'notifications') {
            switchSettingsPane('pane-notifications');
            loadSettings();
        }
        if (tabName === 'audit') loadAuditLogs();
    }
}

export async function loadInterfaces() {
    try {
        const res = await apiFetch('/api/interfaces');
        if (res.ok) {
            state.currentInterfaces = await res.json();
            if (state.currentInterfaces.length === 0) {
                state.currentInterfaces = [{ id: 'wg0', name: 'wg0', listen_port: 51821 }];
            }
            if (!state.currentInterfaces.some(i => i.id === state.currentInterfaceId)) {
                state.currentInterfaceId = state.currentInterfaces[0].id;
                localStorage.setItem('wgui_current_interface', state.currentInterfaceId);
            }
            renderInterfaceTabs();
        }
    } catch (err) {
        console.error('Failed to load interfaces:', err);
    }
}

function renderInterfaceTabs() {
    const container = document.getElementById('interface-tabs');
    if (!container) return;
    container.innerHTML = '';

    state.currentInterfaces.forEach(iface => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `iface-tab-btn ${iface.id === state.currentInterfaceId ? 'active' : ''}`;
        btn.innerHTML = `🛡️ <span>${escapeHtml(iface.id)}</span>`;
        btn.title = `${iface.name} (Port: ${iface.listen_port})`;
        btn.onclick = () => switchInterface(iface.id);
        container.appendChild(btn);
    });

    const exportBtnLabel = document.getElementById('export-conf-btn-label');
    if (exportBtnLabel) {
        exportBtnLabel.textContent = `Export ${state.currentInterfaceId}.conf`;
    }
}

function switchInterface(id) {
    if (state.currentInterfaceId === id) return;
    state.currentInterfaceId = id;
    localStorage.setItem('wgui_current_interface', id);
    renderInterfaceTabs();

    const activeTab = document.querySelector('.nav-item.active');
    if (activeTab && activeTab.getAttribute('data-tab') === 'settings') {
        const cached = state.currentInterfaces.find(i => i.id === id);
        if (cached) applySettingsToForm(cached);
        loadSettings();
    }
    loadDashboardData();
    showToast(`Switched active interface to ${id}`, 'info');
}

function openNewInterfaceModal() {
    const modal = document.getElementById('modal-new-interface');
    if (modal) modal.classList.add('active');
}

async function submitNewInterface(e) {
    e.preventDefault();
    const id = document.getElementById('new-iface-id').value.trim();
    const name = document.getElementById('new-iface-name').value.trim();
    const port = parseInt(document.getElementById('new-iface-port').value, 10);
    const pool = document.getElementById('new-iface-pool').value.trim();
    const pool_v6 = document.getElementById('new-iface-pool-v6').value.trim() || null;
    const mtuVal = parseInt(document.getElementById('new-iface-mtu').value, 10);
    const mss_clamping = document.getElementById('new-iface-mss-clamping').checked;

    const payload = {
        id,
        name,
        listen_port: port,
        address_pool: pool,
        address_pool_v6: pool_v6,
        dns: '1.1.1.1, 8.8.8.8',
        dns_v6: null,
        gateway_endpoint: null,
        hub_subnets: null,
        mtu: isNaN(mtuVal) ? 1420 : mtuVal,
        mss_clamping,
    };

    try {
        const res = await apiFetch('/api/interfaces', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });

        if (res.ok) {
            closeModals();
            await loadInterfaces();
            switchInterface(id);
            showToast(`Created interface ${id} successfully!`, 'success');
        } else {
            const msg = await extractErrorMessage(res, 'Failed to create interface — verify port and identifier');
            showToast(msg, 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Error creating interface', 'error');
    }
}

function restartPollingWithInterval(intervalMs) {
    if (state.dashboardPollingTimer) {
        clearInterval(state.dashboardPollingTimer);
        state.dashboardPollingTimer = null;
    }
    const safeInterval = Math.max(1000, isNaN(intervalMs) ? 2000 : intervalMs);
    state.dashboardPollingTimer = setInterval(() => {
        if (!state.sseConnected && state.authenticated) {
            loadDashboardData();
        }
    }, safeInterval);
}

function startDashboardPolling() {
    const savedRate = parseInt(localStorage.getItem('wg_preset_poll') || '2000', 10);
    restartPollingWithInterval(savedRate);
}

async function bootstrapPortal() {
    await loadInterfaces();
    await loadDashboardData();
    await checkConfigDrift();
    refreshHubPublicIp(false);
    startDashboardPolling();

    connectTelemetryStream({
        onTelemetry: () => applyTelemetryToView(),
        onFallback: () => {
            if (!state.dashboardPollingTimer) {
                startDashboardPolling();
            }
        },
    });
}

async function submitLogin(e) {
    await apiSubmitLogin(e, bootstrapPortal);
}

document.addEventListener('DOMContentLoaded', async () => {
    initNavigation();
    initViewControls();
    loadAppPresets();
    const ok = await checkAuthStatus();
    if (ok) {
        await bootstrapPortal();
    }
});

// Expose all inline HTML event handlers onto window for module script compatibility
Object.assign(window, {
    loadInterfaces,
    switchInterface,
    openNewInterfaceModal,
    submitNewInterface,
    setSiteViewMode,
    setClientViewMode,
    changeSiteSort,
    changeClientSort,
    filterSites,
    filterClients,
    openEditClientModal,
    submitEditClient,
    openEditSiteModal,
    submitEditSite,
    setIperfDirection,
    openIperfModal,
    openMtuOptimizerFromSettings,
    onIperfPeerSelectChange,
    startMtuOptimize,
    applyOptimizedMtu,
    copyIperfFixCommand,
    copyIperfPeerTestCommand,
    startIperfTest,
    copyRemoteProbeCmd,
    showSiteSetupModal,
    copySiteBootstrapCmd,
    copySiteConfigText,
    openNewClientModal,
    openNewSiteModal,
    closeModals,
    submitNewClient,
    submitNewSite,
    showQrModal,
    downloadCurrentClientConfig,
    copyConfigText,
    togglePeer,
    togglePeerMute,
    deletePeer,
    exportServerConfig,
    copyClientConfigDirect,
    exportAllClients,
    loadTopology,
    saveInterfaceSettings,
    detectGatewayEndpoint,
    runInboundPortTest,
    copyPortTestCmd,
    refreshHubPublicIp,
    restartInterfaceService,
    detectHubSubnets,
    saveNotificationSettings,
    applyWebhookToAllInterfaces,
    sendTestNotification,
    switchSettingsPane,
    calculatePoolInspection,
    insertFirewallSnippet,
    clearFirewallScripts,
    derivePublicKeyFromPrivate,
    forceKernelSync,
    syncAllDriftedInterfaces,
    toggleDriftDetails,
    previewCurrentInterfaceConfig,
    copyConfigPreviewText,
    saveAppPresets,
    setPresetMtu,
    setPresetDns,
    loadDiagnostics,
    testRemoteSshConnection,
    downloadDatabaseBackup,
    pruneBandwidthHistory,
    restartPollingWithInterval,
    copyToClipboard,
    showToast,
    submitLogin,
    logoutUser,
});
