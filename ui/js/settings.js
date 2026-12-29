import { state, escapeHtml, showToast, copyToClipboard } from './state.js';
import { apiFetch, extractErrorMessage } from './api.js';
import { loadDashboardData } from './peers.js';

export function applySettingsToForm(iface) {
    if (!iface) return;
    const titleEl = document.getElementById('settings-interface-title');
    if (titleEl) titleEl.textContent = `🛡️ Interface: ${iface.id} (${iface.name || iface.id})`;

    const setVal = (id, v) => {
        const el = document.getElementById(id);
        if (el) el.value = v ?? '';
    };
    setVal('setting-name', iface.name);
    setVal('setting-port', iface.listen_port);
    setVal('setting-pool', iface.address_pool);
    setVal('setting-pool-v6', iface.address_pool_v6 || '');
    setVal('setting-dns', iface.dns);
    setVal('setting-dns-v6', iface.dns_v6 || '');
    setVal('setting-mtu', iface.mtu || 1420);
    const mssEl = document.getElementById('setting-mss-clamping');
    if (mssEl) mssEl.checked = iface.mss_clamping !== false;
    setVal('setting-postup', iface.post_up);
    setVal('setting-postdown', iface.post_down);
    setVal('setting-public-key', iface.public_key || '');
    setVal('setting-gateway-endpoint', iface.gateway_endpoint || '');
    const probeHostEl = document.getElementById('setting-probe-ssh-host');
    if (probeHostEl && !probeHostEl.value) {
        probeHostEl.value = localStorage.getItem('wgui_probe_ssh_host') || '';
    }
    const portTestResEl = document.getElementById('port-test-result');
    if (portTestResEl) {
        portTestResEl.style.display = 'none';
        portTestResEl.innerHTML = '';
    }
    setVal('setting-hub-subnets', iface.hub_subnets || '');
    setVal('setting-webhook', iface.webhook_url || '');

    const tokenEl = document.getElementById('setting-webhook-token');
    if (tokenEl) {
        tokenEl.value = '';
        tokenEl.placeholder = iface.has_webhook_token
            ? '•••••••• (token saved — leave blank to keep)'
            : 'e.g. Basic YWRtaW46... or Bearer token';
    }
    const clearTokenEl = document.getElementById('setting-webhook-clear-token');
    if (clearTokenEl) clearTokenEl.checked = false;

    calculatePoolInspection();
}

export async function loadSettings() {
    const cached = state.currentInterfaces.find(i => i.id === state.currentInterfaceId);
    if (cached) {
        applySettingsToForm(cached);
    }

    try {
        const res = await apiFetch(`/api/interfaces/${encodeURIComponent(state.currentInterfaceId)}`).then(
            r => (r.ok ? r : apiFetch('/api/interface')),
        );
        if (res.ok) {
            const iface = await res.json();
            applySettingsToForm(iface);
            const idx = state.currentInterfaces.findIndex(i => i.id === iface.id);
            if (idx !== -1) {
                state.currentInterfaces[idx] = iface;
            } else {
                state.currentInterfaces.push(iface);
            }
        }
    } catch (err) {
        console.error(err);
    }
}

export async function saveInterfaceSettings(e) {
    e.preventDefault();
    const webhookVal = document.getElementById('setting-webhook').value.trim();
    const webhookTokenVal = document.getElementById('setting-webhook-token').value.trim();
    const clearWebhookToken = document.getElementById('setting-webhook-clear-token')?.checked || false;
    const poolV6 = document.getElementById('setting-pool-v6')?.value.trim() || null;
    const dnsV6 = document.getElementById('setting-dns-v6')?.value.trim() || null;
    const mtuVal = parseInt(document.getElementById('setting-mtu')?.value, 10);
    const mss_clamping = document.getElementById('setting-mss-clamping')?.checked ?? true;

    const payload = {
        name: document.getElementById('setting-name').value,
        public_key: document.getElementById('setting-public-key').value.trim() || null,
        gateway_endpoint: document.getElementById('setting-gateway-endpoint').value.trim() || null,
        hub_subnets: document.getElementById('setting-hub-subnets').value.trim() || null,
        listen_port: parseInt(document.getElementById('setting-port').value, 10),
        address_pool: document.getElementById('setting-pool').value,
        address_pool_v6: poolV6,
        dns: document.getElementById('setting-dns').value,
        dns_v6: dnsV6,
        post_up: document.getElementById('setting-postup').value,
        post_down: document.getElementById('setting-postdown').value,
        webhook_url: webhookVal ? webhookVal : null,
        webhook_token: webhookTokenVal ? webhookTokenVal : null,
        clear_webhook_token: clearWebhookToken,
        mtu: isNaN(mtuVal) ? 1420 : mtuVal,
        mss_clamping,
    };

    try {
        const res = await apiFetch(`/api/interfaces/${encodeURIComponent(state.currentInterfaceId)}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });
        if (res.ok) {
            const updated = await res.json();
            applySettingsToForm(updated);
            showToast(`Interface ${state.currentInterfaceId} settings updated successfully!`, 'success');
            if (window.loadInterfaces) await window.loadInterfaces();
            await loadDashboardData();
            await checkConfigDrift();
        } else {
            const msg = await extractErrorMessage(res, 'Failed to save interface settings');
            showToast(msg, 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Failed to save interface settings', 'error');
    }
}

export async function detectGatewayEndpoint() {
    const btn = document.querySelector('[onclick="detectGatewayEndpoint()"]');
    const input = document.getElementById('setting-gateway-endpoint');
    if (btn) {
        btn.textContent = '⏳ Detecting...';
        btn.disabled = true;
    }
    try {
        const res = await fetch('https://api.ipify.org?format=text');
        if (res.ok) {
            input.value = await res.text();
            showToast('Public IP detected!', 'success');
        } else {
            showToast('Could not detect public IP', 'error');
        }
    } catch {
        showToast('Could not detect public IP — check internet access', 'error');
    } finally {
        if (btn) {
            btn.textContent = '🔍 Auto-Detect';
            btn.disabled = false;
        }
    }
}

let activePortTestTimer = null;

function renderPortTestResult(data) {
    const box = document.getElementById('port-test-result');
    if (!box) return;
    box.style.display = 'block';

    if (data.status === 'reachable') {
        box.innerHTML = `<div style="padding: 0.65rem 0.85rem; border-radius: 6px; background: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.35); color: #34d399; font-size: 0.88em;">
            <strong>✅ Port ${escapeHtml(String(data.port))} Reachable</strong> — ${escapeHtml(data.detail)}
        </div>`;
        return;
    }

    if (data.status === 'blocked' || data.status === 'error') {
        const icon = data.status === 'blocked' ? '🚫' : '❌';
        box.innerHTML = `<div style="padding: 0.65rem 0.85rem; border-radius: 6px; background: rgba(239, 68, 68, 0.12); border: 1px solid rgba(239, 68, 68, 0.35); color: #f87171; font-size: 0.88em;">
            <strong>${icon} Port ${escapeHtml(String(data.port))} Unreachable</strong> — ${escapeHtml(data.detail)}
        </div>`;
        return;
    }

    // Listening (manual mode)
    box.innerHTML = `<div style="padding: 0.85rem 1rem; border-radius: 6px; background: rgba(59, 130, 246, 0.1); border: 1px solid rgba(59, 130, 246, 0.3); color: var(--text-primary); font-size: 0.88em;">
        <div style="margin-bottom: 0.55rem;">⏳ <strong>${escapeHtml(data.detail)}</strong> Run this on any external server:</div>
        <div style="display: flex; gap: 0.65rem; align-items: stretch; flex-direction: column;">
            <code id="port-test-manual-cmd" style="display: block; width: 100%; padding: 0.7rem 0.85rem; border-radius: 6px; background: rgba(0, 0, 0, 0.38); font-size: 0.86em; line-height: 1.5; white-space: pre-wrap; word-break: break-all; user-select: all;">${escapeHtml(data.manual_cmd)}</code>
            <div style="display: flex; justify-content: flex-end;">
                <button type="button" class="btn btn-secondary" onclick="copyPortTestCmd()" style="padding: 0.45rem 0.9rem; white-space: nowrap;">📋 Copy Command</button>
            </div>
        </div>
    </div>`;
}

export function copyPortTestCmd() {
    const el = document.getElementById('port-test-manual-cmd');
    if (!el) return;
    navigator.clipboard.writeText(el.textContent).then(() => {
        showToast('Probe command copied!', 'success');
    }).catch(() => {
        showToast('Failed to copy command', 'error');
    });
}

export async function runInboundPortTest() {
    if (activePortTestTimer) {
        clearInterval(activePortTestTimer);
        activePortTestTimer = null;
    }
    const ifaceId = state.currentInterfaceId || 'wg0';
    const portVal = parseInt(document.getElementById('setting-port')?.value || '', 10);
    const targetHost = document.getElementById('setting-gateway-endpoint')?.value.trim() || null;
    const probeSshHost = document.getElementById('setting-probe-ssh-host')?.value.trim() || null;
    const btn = document.getElementById('btn-test-inbound-port');
    const box = document.getElementById('port-test-result');

    if (!portVal || portVal < 1 || portVal > 65535) {
        showToast('Enter a valid Listen Port (1-65535) first', 'error');
        return;
    }

    if (probeSshHost) {
        localStorage.setItem('wgui_probe_ssh_host', probeSshHost);
    } else {
        localStorage.removeItem('wgui_probe_ssh_host');
    }

    if (btn) {
        btn.textContent = probeSshHost ? '⏳ Testing...' : '⏳ Listening...';
        btn.disabled = true;
    }
    if (box) {
        box.style.display = 'block';
        box.innerHTML = `<div style="padding: 0.6rem 0.85rem; border-radius: 6px; background: rgba(255,255,255,0.04); border: 1px solid var(--border-color); color: var(--text-muted); font-size: 0.86em;">
            ⏳ ${probeSshHost ? `Sending UDP probe from ${escapeHtml(probeSshHost)} to port ${portVal}...` : `Starting ${portVal} UDP listener...`}
        </div>`;
    }

    try {
        const res = await apiFetch(`/api/interfaces/${encodeURIComponent(ifaceId)}/port-test`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                port: portVal,
                target_host: targetHost,
                probe_ssh_host: probeSshHost,
            }),
        });
        const data = await res.json();
        if (!res.ok) {
            renderPortTestResult({
                port: portVal,
                status: 'error',
                detail: data.error || 'Port test failed',
            });
            return;
        }

        renderPortTestResult(data);
        if (data.mode === 'manual' && data.status === 'listening') {
            let attempts = 0;
            activePortTestTimer = setInterval(async () => {
                attempts += 1;
                try {
                    const pollRes = await apiFetch(`/api/interfaces/${encodeURIComponent(ifaceId)}/port-test/${encodeURIComponent(data.test_id)}`);
                    if (pollRes.ok) {
                        const pollData = await pollRes.json();
                        renderPortTestResult(pollData);
                        if (pollData.status !== 'listening' || attempts >= 18) {
                            clearInterval(activePortTestTimer);
                            activePortTestTimer = null;
                            if (btn) {
                                btn.textContent = '⚡ Test Port';
                                btn.disabled = false;
                            }
                        }
                    }
                } catch {
                    clearInterval(activePortTestTimer);
                    activePortTestTimer = null;
                    if (btn) {
                        btn.textContent = '⚡ Test Port';
                        btn.disabled = false;
                    }
                }
            }, 1000);
            return;
        }
    } catch (err) {
        console.error(err);
        renderPortTestResult({
            port: portVal,
            status: 'error',
            detail: 'Network error running port test',
        });
    } finally {
        if (!activePortTestTimer && btn) {
            btn.textContent = '⚡ Test Port';
            btn.disabled = false;
        }
    }
}

export async function refreshHubPublicIp(forceRefresh = false) {
    const badge = document.getElementById('hub-wan-badge');
    if (badge && forceRefresh) {
        badge.textContent = '🌐 WAN: ...';
        badge.disabled = true;
    }
    try {
        const res = await apiFetch(`/api/interface/public-ip${forceRefresh ? '?refresh=true' : ''}`);
        if (res.ok) {
            const data = await res.json();
            if (badge) {
                badge.textContent = data.public_ip ? `🌐 WAN: ${data.public_ip}` : '🌐 WAN: Unknown';
            }
            if (forceRefresh && data.public_ip) {
                showToast(`Hub Public IP: ${data.public_ip}`, 'success');
            }
        } else if (badge) {
            badge.textContent = '🌐 WAN: Unavailable';
        }
    } catch {
        if (badge) badge.textContent = '🌐 WAN: Unavailable';
    } finally {
        if (badge) badge.disabled = false;
    }
}

export async function restartInterfaceService() {
    const ifaceId = state.currentInterfaceId || 'wg0';
    if (!confirm(`Run "systemctl restart wg-quick@${ifaceId}" on the host?\n\nThis will briefly interrupt active tunnels on ${ifaceId}.`)) {
        return;
    }
    const btn = document.getElementById('btn-restart-service');
    if (btn) {
        btn.textContent = '⏳ Restarting...';
        btn.disabled = true;
    }
    try {
        const res = await apiFetch(`/api/interfaces/${encodeURIComponent(ifaceId)}/restart`, {
            method: 'POST',
        });
        const data = await res.json();
        if (res.ok) {
            showToast(`✅ ${data.message || `Restarted wg-quick@${ifaceId}`}`, 'success');
            await loadDashboardData();
        } else {
            showToast(data.error || `Failed to restart wg-quick@${ifaceId}`, 'error');
        }
    } catch (err) {
        console.error(err);
        showToast(`Error restarting wg-quick@${ifaceId}`, 'error');
    } finally {
        if (btn) {
            btn.textContent = '🔄 Restart Service';
            btn.disabled = false;
        }
    }
}

export async function detectHubSubnets() {
    const btn = document.querySelector('[onclick="detectHubSubnets()"]');
    const input = document.getElementById('setting-hub-subnets');
    if (btn) {
        btn.textContent = '⏳ Detecting...';
        btn.disabled = true;
    }
    try {
        const res = await apiFetch('/api/interface/detect-subnets');
        if (res.ok) {
            const data = await res.json();
            if (data.subnets) {
                input.value = data.subnets;
                showToast(`Detected Hub subnets: ${data.subnets}`, 'success');
            } else {
                showToast('No active physical LAN subnets detected', 'info');
            }
        } else {
            showToast('Failed to detect Hub subnets from host', 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Error querying Hub subnets', 'error');
    } finally {
        if (btn) {
            btn.textContent = '🔍 Auto-Detect';
            btn.disabled = false;
        }
    }
}

export async function saveNotificationSettings(e) {
    e.preventDefault();
    const webhookVal = document.getElementById('setting-webhook').value.trim();
    const webhookTokenVal = document.getElementById('setting-webhook-token').value.trim();
    const clearWebhookToken = document.getElementById('setting-webhook-clear-token')?.checked || false;

    try {
        const resIface = await apiFetch(`/api/interfaces/${encodeURIComponent(state.currentInterfaceId)}`);
        if (!resIface.ok) {
            showToast('Failed to load interface details', 'error');
            return;
        }
        const iface = await resIface.json();

        const payload = {
            name: iface.name,
            listen_port: iface.listen_port,
            address_pool: iface.address_pool,
            address_pool_v6: iface.address_pool_v6 || null,
            dns: iface.dns,
            dns_v6: iface.dns_v6 || null,
            post_up: iface.post_up || '',
            post_down: iface.post_down || '',
            webhook_url: webhookVal ? webhookVal : null,
            webhook_token: webhookTokenVal ? webhookTokenVal : null,
            clear_webhook_token: clearWebhookToken,
            gateway_endpoint: iface.gateway_endpoint || null,
            hub_subnets: iface.hub_subnets || null,
            mtu: iface.mtu || 1420,
            mss_clamping: iface.mss_clamping !== false,
            public_key: iface.public_key || null,
        };

        const res = await apiFetch(`/api/interfaces/${encodeURIComponent(state.currentInterfaceId)}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });
        if (res.ok) {
            const updated = await res.json();
            applySettingsToForm(updated);
            showToast(`Notification settings saved for ${state.currentInterfaceId}!`, 'success');
            if (window.loadInterfaces) await window.loadInterfaces();
            await loadDashboardData();
        } else {
            const msg = await extractErrorMessage(res, 'Failed to save notification settings');
            showToast(msg, 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Error saving notification settings', 'error');
    }
}

export async function applyWebhookToAllInterfaces(btnEl) {
    const webhookVal = document.getElementById('setting-webhook').value.trim();
    const webhookTokenVal = document.getElementById('setting-webhook-token').value.trim();
    const clearWebhookToken = document.getElementById('setting-webhook-clear-token')?.checked || false;

    if (!confirm('Apply these webhook notification settings to ALL configured WireGuard interfaces?')) {
        return;
    }

    if (btnEl) btnEl.disabled = true;
    try {
        const res = await apiFetch('/api/notifications/apply-all', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                webhook_url: webhookVal ? webhookVal : null,
                webhook_token: webhookTokenVal ? webhookTokenVal : null,
                clear_webhook_token: clearWebhookToken,
            }),
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
            showToast(data.message || 'Applied webhook settings to all interfaces!', 'success');
            if (window.loadInterfaces) await window.loadInterfaces();
            await loadSettings();
        } else {
            showToast(data.error || 'Failed to apply settings across interfaces', 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Error applying settings across interfaces', 'error');
    } finally {
        if (btnEl) btnEl.disabled = false;
    }
}

export async function sendTestNotification(btnEl) {
    const urlVal = document.getElementById('setting-webhook').value.trim();
    const tokenVal = document.getElementById('setting-webhook-token').value.trim();

    if (!urlVal) {
        showToast('Please enter an Alert Webhook URL before testing', 'error');
        return;
    }

    let oldText = '';
    if (btnEl) {
        oldText = btnEl.innerHTML;
        btnEl.innerHTML = '⏳ Sending Notification...';
        btnEl.disabled = true;
    }

    try {
        const res = await apiFetch('/api/notifications/test', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                webhook_url: urlVal,
                webhook_token: tokenVal ? tokenVal : null,
            }),
        });

        const data = await res.json().catch(() => ({}));
        if (res.ok) {
            showToast(data.message || 'Test notification sent!', 'success');
        } else {
            showToast(data.error || 'Failed to send test notification', 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Error dispatching test notification', 'error');
    } finally {
        if (btnEl) {
            btnEl.innerHTML = oldText || '🔔 Send Test Notification';
            btnEl.disabled = false;
        }
    }
}

export function switchSettingsPane(paneId) {
    document.querySelectorAll('.settings-nav-btn').forEach(btn => {
        btn.classList.toggle('active', btn.getAttribute('data-pane') === paneId);
    });
    document.querySelectorAll('.settings-pane').forEach(pane => {
        pane.classList.toggle('active', pane.id === paneId);
    });
    if (paneId === 'pane-diagnostics') loadDiagnostics();
    if (paneId === 'pane-backup') loadBackupStats();
}

export function calculatePoolInspection() {
    const poolInput = document.getElementById('setting-pool');
    if (!poolInput) return;
    const poolVal = poolInput.value.trim();
    const badgeEl = document.getElementById('ip-pool-status-badge');
    const rangeEl = document.getElementById('ip-stat-range');
    const capEl = document.getElementById('ip-stat-capacity');
    const allocEl = document.getElementById('ip-stat-allocated');
    const progEl = document.getElementById('ip-stat-progress');

    const cidrMatch = poolVal.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
    if (!cidrMatch) {
        if (badgeEl) {
            badgeEl.textContent = 'Invalid CIDR';
            badgeEl.className = 'metric-badge red';
        }
        if (rangeEl) rangeEl.textContent = 'Invalid Format';
        if (capEl) capEl.textContent = '-';
        return;
    }

    const [, o1, o2, o3, , prefixStr] = cidrMatch;
    const prefix = parseInt(prefixStr, 10);
    if (prefix < 8 || prefix > 30) {
        if (badgeEl) {
            badgeEl.textContent = 'Prefix /8 - /30';
            badgeEl.className = 'metric-badge red';
        }
        return;
    }

    if (badgeEl) {
        badgeEl.textContent = `Valid /${prefix} Pool`;
        badgeEl.className = 'metric-badge green';
    }

    const totalHosts = Math.pow(2, 32 - prefix) - 2;
    const baseOctets = `${o1}.${o2}.${o3}`;
    if (rangeEl) {
        if (prefix >= 24) {
            rangeEl.textContent = `${baseOctets}.2 - ${baseOctets}.${Math.min(254, totalHosts)}`;
        } else {
            rangeEl.textContent = `${o1}.${o2}.0.2 - Dynamic Hub Pool`;
        }
    }
    if (capEl) capEl.textContent = `${totalHosts.toLocaleString()} Usable IPs`;

    const peersOnIface = (state.allPeersCache || []).filter(p => p.interface_id === state.currentInterfaceId);
    const peerCount = peersOnIface.length;
    const percent = Math.min(100, Math.round((peerCount / Math.max(1, totalHosts)) * 100));

    if (allocEl) allocEl.textContent = `${peerCount} Peers (${percent}%)`;
    if (progEl) progEl.style.width = `${Math.max(2, percent)}%`;
}

function interfaceFwmark(interfaceId) {
    const m = /^wg(\d+)$/.exec(interfaceId || '');
    if (m) {
        return `0x${(0x90 + (parseInt(m[1], 10) & 0xff)).toString(16)}`;
    }
    let hash = 0;
    for (const ch of (interfaceId || 'wg0')) {
        hash = ((hash * 31) + ch.charCodeAt(0)) >>> 0;
    }
    return `0x${(0xa0 + (hash % 0x5f)).toString(16)}`;
}

export function insertFirewallSnippet(type) {
    const postUpEl = document.getElementById('setting-postup');
    const postDownEl = document.getElementById('setting-postdown');
    if (!postUpEl || !postDownEl) return;

    const ifaceId = state.currentInterfaceId || 'wg0';
    let upRule = '';
    let downRule = '';

    if (type === 'nat') {
        const egress = prompt('Enter egress physical network interface for NAT Masquerade (e.g. eth0, vmbr0):', 'vmbr0');
        if (!egress) return;
        const mark = interfaceFwmark(ifaceId);
        upRule = `iptables -t mangle -A PREROUTING -i ${ifaceId} -j MARK --set-mark ${mark}; iptables -t nat -A POSTROUTING -m mark --mark ${mark} -o ${egress} -j MASQUERADE`;
        downRule = `iptables -t mangle -D PREROUTING -i ${ifaceId} -j MARK --set-mark ${mark}; iptables -t nat -D POSTROUTING -m mark --mark ${mark} -o ${egress} -j MASQUERADE`;
    } else if (type === 'forward') {
        upRule = 'iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT';
        downRule = 'iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT';
    } else if (type === 'isolate') {
        upRule = 'iptables -I FORWARD -i %i -o %i -j DROP';
        downRule = 'iptables -D FORWARD -i %i -o %i -j DROP';
    } else if (type === 'mss') {
        upRule = 'iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o %i -j TCPMSS --clamp-mss-to-pmtu';
        downRule = 'iptables -t mangle -D POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o %i -j TCPMSS --clamp-mss-to-pmtu';
    }

    if (upRule) {
        postUpEl.value = postUpEl.value.trim() ? `${postUpEl.value.trim()}; ${upRule}` : upRule;
        postDownEl.value = postDownEl.value.trim() ? `${postDownEl.value.trim()}; ${downRule}` : downRule;
        showToast('Injected firewall rules into PostUp and PostDown!', 'success');
    }
}

export function clearFirewallScripts() {
    if (confirm('Clear both PostUp and PostDown script areas?')) {
        const postUpEl = document.getElementById('setting-postup');
        const postDownEl = document.getElementById('setting-postdown');
        if (postUpEl) postUpEl.value = '';
        if (postDownEl) postDownEl.value = '';
        showToast('Firewall scripts cleared', 'info');
    }
}

export async function derivePublicKeyFromPrivate() {
    try {
        const res = await apiFetch(`/api/interfaces/${encodeURIComponent(state.currentInterfaceId)}/derive-key`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({}),
        });
        if (res.ok) {
            const data = await res.json();
            const pubEl = document.getElementById('setting-public-key');
            if (pubEl && data.public_key) {
                pubEl.value = data.public_key;
                showToast('Curve25519 Public Key derived successfully!', 'success');
            }
        } else {
            showToast('Failed to auto-derive public key', 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Error deriving public key', 'error');
    }
}

export async function forceKernelSync() {
    try {
        const res = await apiFetch(`/api/interfaces/${encodeURIComponent(state.currentInterfaceId)}/sync`, { method: 'POST' });
        if (res.ok) {
            showToast(`Kernel synchronized for ${state.currentInterfaceId} (wg syncconf)!`, 'success');
            await loadDashboardData();
            await checkConfigDrift();
        } else {
            const msg = await extractErrorMessage(res, 'Failed to synchronize kernel interface');
            showToast(msg, 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Error syncing interface', 'error');
    }
}

export async function syncAllDriftedInterfaces(btn) {
    if (btn) btn.disabled = true;
    try {
        const driftRes = await apiFetch('/api/diagnostics/drift');
        if (!driftRes.ok) return;
        const drift = await driftRes.json();
        const driftedIds = (drift.interfaces || []).filter(i => !i.in_sync).map(i => i.interface_id);
        const targets = driftedIds.length > 0 ? driftedIds : [state.currentInterfaceId];

        const synced = [];
        for (const id of targets) {
            const syncRes = await apiFetch(`/api/interfaces/${encodeURIComponent(id)}/sync`, { method: 'POST' });
            if (!syncRes.ok) {
                const msg = await extractErrorMessage(syncRes, `Failed to sync ${id}`);
                showToast(msg, 'error');
                await checkConfigDrift();
                return;
            }
            synced.push(id);
        }
        showToast(`Synchronized kernel config for ${synced.join(', ')}`, 'success');
        await loadDashboardData();
        await checkConfigDrift();
    } catch (err) {
        console.error(err);
        showToast('Failed to synchronize drifted interfaces', 'error');
    } finally {
        if (btn) btn.disabled = false;
    }
}

export async function previewCurrentInterfaceConfig() {
    try {
        const res = await apiFetch(`/api/interfaces/${encodeURIComponent(state.currentInterfaceId)}/preview`);
        if (res.ok) {
            const data = await res.json();
            document.getElementById('config-preview-title').textContent = `🛡️ Live Server Config Preview (${data.interface_id}.conf)`;
            document.getElementById('config-preview-content').value = data.config;
            document.getElementById('modal-config-preview').classList.add('active');
        } else {
            showToast('Could not generate server config preview', 'error');
        }
    } catch (err) {
        console.error(err);
        showToast('Error generating config preview', 'error');
    }
}

export async function copyConfigPreviewText() {
    const el = document.getElementById('config-preview-content');
    if (el && el.value) {
        const copied = await copyToClipboard(el.value);
        if (copied) {
            showToast('Server configuration copied to clipboard!', 'success');
        } else {
            showToast('Failed to copy config to clipboard', 'error');
        }
    }
}

export function saveAppPresets(e) {
    if (e) e.preventDefault();
    const mode = document.getElementById('preset-mode-split')?.checked ? 'split' : 'full';
    const mtu = document.getElementById('preset-client-mtu')?.value || '1420';
    const dns = document.getElementById('preset-client-dns')?.value || '1.1.1.1, 1.0.0.1';
    const poll = document.getElementById('preset-polling-rate')?.value || '2000';

    localStorage.setItem('wg_preset_mode', mode);
    localStorage.setItem('wg_preset_mtu', mtu);
    localStorage.setItem('wg_preset_dns', dns);
    localStorage.setItem('wg_preset_poll', poll);

    if (window.restartPollingWithInterval) {
        window.restartPollingWithInterval(parseInt(poll, 10));
    }
    showToast('App and client presets saved!', 'success');
}

export function loadAppPresets() {
    const mode = localStorage.getItem('wg_preset_mode') || 'full';
    const mtu = localStorage.getItem('wg_preset_mtu') || '1420';
    const dns = localStorage.getItem('wg_preset_dns') || '1.1.1.1, 1.0.0.1';
    const poll = localStorage.getItem('wg_preset_poll') || '2000';

    if (mode === 'split') {
        const splitRadio = document.getElementById('preset-mode-split');
        if (splitRadio) splitRadio.checked = true;
    } else {
        const fullRadio = document.getElementById('preset-mode-full');
        if (fullRadio) fullRadio.checked = true;
    }

    const mtuEl = document.getElementById('preset-client-mtu');
    if (mtuEl) mtuEl.value = mtu;

    const dnsEl = document.getElementById('preset-client-dns');
    if (dnsEl) dnsEl.value = dns;

    const pollEl = document.getElementById('preset-polling-rate');
    if (pollEl) pollEl.value = poll;
}

export function setPresetMtu(val) {
    const el = document.getElementById('preset-client-mtu');
    if (el) el.value = val;
}

export function setPresetDns(val) {
    const el = document.getElementById('preset-client-dns');
    if (el) el.value = val;
}

export function toggleDriftDetails() {
    const panel = document.getElementById('drift-details-panel');
    const btn = document.getElementById('drift-details-toggle');
    if (!panel) return;
    const isHidden = panel.style.display === 'none' || !panel.style.display;
    panel.style.display = isHidden ? 'block' : 'none';
    if (btn) btn.textContent = isHidden ? '🔼 Hide Details' : '🔍 View Details';
}

export function renderDriftUi(drift) {
    const banner = document.getElementById('drift-banner');
    const bannerText = document.getElementById('drift-banner-text');
    const detailsPanel = document.getElementById('drift-details-panel');
    const detailsBtn = document.getElementById('drift-details-toggle');
    const diagDriftEl = document.getElementById('diag-drift-status');

    if (!drift || !drift.telemetry_ready) {
        if (banner) banner.style.display = 'none';
        if (diagDriftEl) {
            diagDriftEl.textContent = 'Waiting for Telemetry';
            diagDriftEl.style.color = 'var(--text-muted)';
        }
        return;
    }

    if (drift.in_sync) {
        if (banner) banner.style.display = 'none';
        if (detailsPanel) {
            detailsPanel.style.display = 'none';
            detailsPanel.innerHTML = '';
        }
        if (detailsBtn) detailsBtn.textContent = '🔍 View Details';
        if (diagDriftEl) {
            diagDriftEl.textContent = 'In Sync (100%)';
            diagDriftEl.style.color = 'var(--accent-green)';
        }
        return;
    }

    const drifted = (drift.interfaces || []).filter(i => !i.in_sync);
    const details = drifted.map(i => {
        const parts = [];
        if (i.missing_in_kernel.length) parts.push(`${i.missing_in_kernel.length} missing`);
        if (i.unmanaged_in_kernel.length) parts.push(`${i.unmanaged_in_kernel.length} unmanaged`);
        return `${i.interface_id} (${parts.join(', ')})`;
    });

    if (banner && bannerText) {
        bannerText.textContent = `Kernel config drift detected on ${details.join(' • ')}.`;
        banner.style.display = 'flex';
    }
    if (detailsPanel) {
        detailsPanel.innerHTML = drifted.map(i => {
            const items = [];
            (i.missing_in_kernel || []).forEach(p => {
                const label = p.name ? `<strong>${escapeHtml(p.name)}</strong>` : '<em>Unnamed Peer</em>';
                items.push(`<div style="margin: 0.2rem 0;">➕ <span style="color: #fbbf24;">Missing in kernel:</span> ${label} <code style="font-size: 0.8em; opacity: 0.8;">(${escapeHtml(p.public_key)})</code></div>`);
            });
            (i.unmanaged_in_kernel || []).forEach(p => {
                const label = p.name ? `<strong>${escapeHtml(p.name)}</strong>` : '<em>Unknown / Unmanaged</em>';
                items.push(`<div style="margin: 0.2rem 0;">➖ <span style="color: #f87171;">Extra in kernel:</span> ${label} <code style="font-size: 0.8em; opacity: 0.8;">(${escapeHtml(p.public_key)})</code></div>`);
            });
            return `<div style="margin-bottom: 0.45rem;">
                <div style="font-weight: 600; color: var(--text-primary); margin-bottom: 0.2rem;">Interface <code>${escapeHtml(i.interface_id)}</code></div>
                ${items.join('')}
            </div>`;
        }).join('');
    }
    if (diagDriftEl) {
        diagDriftEl.textContent = `Drift: ${details.join(', ')}`;
        diagDriftEl.style.color = '#fbbf24';
    }
}

export async function checkConfigDrift() {
    try {
        const res = await apiFetch('/api/diagnostics/drift');
        if (res.ok) {
            const drift = await res.json();
            renderDriftUi(drift);
        }
    } catch {
        // Ignore transient drift check failures
    }
}

export async function loadDiagnostics() {
    try {
        const res = await apiFetch('/api/diagnostics');
        if (res.ok) {
            const data = await res.json();
            const sshModeEl = document.getElementById('diag-ssh-mode');
            const sshTargetEl = document.getElementById('diag-ssh-target');
            const sshMuxEl = document.getElementById('diag-ssh-mux');

            if (sshModeEl) {
                sshModeEl.textContent = data.ssh_sync_enabled ? 'Remote SSH Sync' : 'Local Linux Host';
                sshModeEl.style.color = data.ssh_sync_enabled ? 'var(--accent-cyan)' : 'var(--accent-green)';
            }
            if (sshTargetEl) sshTargetEl.textContent = data.ssh_target || 'N/A';
            if (sshMuxEl) {
                sshMuxEl.textContent = data.ssh_mux_active ? 'Active (OpenSSH Mux)' : 'Standby / Ready';
                sshMuxEl.style.color = data.ssh_mux_active ? 'var(--accent-green)' : 'var(--text-muted)';
            }
            if (data.config_drift) {
                renderDriftUi(data.config_drift);
            }
        }
    } catch (err) {
        console.error('Failed to load diagnostics:', err);
    }
}

export async function testRemoteSshConnection(btn) {
    if (btn) {
        btn.textContent = '⏳ Testing Connection...';
        btn.disabled = true;
    }
    const logEl = document.getElementById('diag-console-log');
    const badgeEl = document.getElementById('diag-latency-badge');

    if (logEl) logEl.textContent = 'Executing OpenSSH diagnostic check...';

    try {
        const res = await apiFetch('/api/diagnostics/ssh-test', { method: 'POST' });
        if (res.ok) {
            const data = await res.json();
            if (badgeEl) {
                badgeEl.textContent = `${data.latency_ms} ms RTT`;
                badgeEl.className = data.success ? 'metric-badge green' : 'metric-badge red';
                badgeEl.style.display = 'inline-block';
            }
            if (logEl) {
                logEl.textContent = `[${new Date().toLocaleTimeString()}] Target: ${data.target} (Latency: ${data.latency_ms} ms)\nStatus: ${data.success ? 'SUCCESS' : 'FAILED'}\n\n${data.output}`;
            }
            showToast(data.success ? `SSH Test Passed (${data.latency_ms} ms)` : 'SSH Test Failed', data.success ? 'success' : 'error');
        } else {
            if (logEl) logEl.textContent = 'Failed to execute SSH test from server';
            showToast('SSH Diagnostic failed', 'error');
        }
    } catch (err) {
        if (logEl) logEl.textContent = 'Error: ' + err.message;
        showToast('SSH Test error', 'error');
    } finally {
        if (btn) {
            btn.textContent = '🔍 Test Remote SSH Connection & Latency';
            btn.disabled = false;
        }
    }
}

export async function loadBackupStats() {
    try {
        const res = await apiFetch('/api/database/stats');
        if (res.ok) {
            const data = await res.json();
            const pathEl = document.getElementById('backup-db-path');
            const sizeEl = document.getElementById('backup-db-size');
            const samplesEl = document.getElementById('backup-db-samples');

            if (pathEl) pathEl.textContent = data.db_path || 'wireguard_ui.db';
            if (sizeEl) {
                const bytes = data.db_size_bytes || 0;
                sizeEl.textContent = bytes > 1048576 ? `${(bytes / 1048576).toFixed(2)} MB` : `${(bytes / 1024).toFixed(1)} KB`;
            }
            if (samplesEl) {
                samplesEl.textContent = `${(data.bandwidth_samples_count || 0).toLocaleString()} samples (${(data.audit_logs_count || 0).toLocaleString()} audit logs)`;
            }
        }
    } catch (err) {
        console.error('Failed to load backup stats:', err);
    }
}

export function downloadDatabaseBackup() {
    window.location.href = '/api/database/backup';
    showToast('Database snapshot download initiated', 'info');
}

export async function pruneBandwidthHistory(btn) {
    const daysSelect = document.getElementById('prune-days-select');
    const days = parseInt(daysSelect?.value || '7', 10);

    if (confirm(`Are you sure you want to prune bandwidth samples older than ${days} days?`)) {
        if (btn) btn.disabled = true;
        try {
            const res = await apiFetch('/api/analytics/prune', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ days }),
            });
            if (res.ok) {
                const data = await res.json();
                showToast(data.message || 'Bandwidth history pruned successfully!', 'success');
                loadBackupStats();
                loadDashboardData();
            } else {
                showToast('Failed to prune bandwidth history', 'error');
            }
        } catch (err) {
            console.error(err);
            showToast('Error pruning bandwidth history', 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    }
}

export async function loadAuditLogs() {
    try {
        const res = await apiFetch('/api/logs');
        if (res.ok) {
            const logs = await res.json();
            const tbody = document.getElementById('audit-logs-table');
            if (!tbody) return;
            tbody.innerHTML = '';

            logs.forEach(log => {
                const tr = document.createElement('tr');
                const dateStr = new Date(log.timestamp * 1000).toLocaleString();
                tr.innerHTML = `
                    <td style="font-family: var(--font-mono); font-size: 0.8rem; color: var(--text-dim);">${dateStr}</td>
                    <td><span class="tag">${escapeHtml(log.action)}</span></td>
                    <td><strong>${escapeHtml(log.target)}</strong></td>
                    <td style="color: var(--text-muted);">${escapeHtml(log.details)}</td>
                `;
                tbody.appendChild(tr);
            });
        }
    } catch (err) {
        console.error(err);
    }
}
