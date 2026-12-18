import { state, formatSpeed } from './state.js';
import { apiFetch } from './api.js';

export async function renderBandwidthChart() {
    try {
        const ifaceQuery = state.currentInterfaceId
            ? `?interface_id=${encodeURIComponent(state.currentInterfaceId)}`
            : '';
        const res = await apiFetch(`/api/analytics/bandwidth${ifaceQuery}`);
        if (!res.ok) return;
        const rawSamples = await res.json();
        const svg = document.getElementById('bandwidth-chart');
        const wrapper = document.getElementById('bandwidth-chart-wrapper');
        const tooltip = document.getElementById('chart-tooltip');
        if (!svg || !wrapper || !Array.isArray(rawSamples) || rawSamples.length === 0) return;

        // Guarantee chronological left-to-right order (past -> present)
        const samples = rawSamples.slice().sort((a, b) => a.timestamp - b.timestamp);

        let maxRx = 0;
        let maxTx = 0;
        samples.forEach(s => {
            if (s.rx_speed_bps > maxRx) maxRx = s.rx_speed_bps;
            if (s.tx_speed_bps > maxTx) maxTx = s.tx_speed_bps;
        });

        const peakRxEl = document.getElementById('chart-peak-rx');
        const peakTxEl = document.getElementById('chart-peak-tx');
        if (peakRxEl) peakRxEl.textContent = formatSpeed(maxRx);
        if (peakTxEl) peakTxEl.textContent = formatSpeed(maxTx);

        const w = 800;
        const h = 210;
        const padLeft = 68;
        const padRight = 20;
        const padTop = 22;
        const padBottom = 32;
        const plotW = w - padLeft - padRight;
        const plotH = h - padTop - padBottom;

        const peakMax = Math.max(maxRx, maxTx);
        const maxSpeed = peakMax <= 0 ? 1024 : peakMax * 1.15;

        const yLevels = [1.0, 0.66, 0.33, 0.0];
        let gridSvg = '';
        yLevels.forEach(lvl => {
            const y = padTop + (1.0 - lvl) * plotH;
            const speedVal = lvl * (maxSpeed / 1.15);
            gridSvg += `
                <line x1="${padLeft}" y1="${y.toFixed(1)}" x2="${w - padRight}" y2="${y.toFixed(1)}" stroke="rgba(255, 255, 255, 0.08)" stroke-dasharray="3 3" stroke-width="1"/>
                <text x="${padLeft - 8}" y="${(y + 3.5).toFixed(1)}" fill="#64748b" font-size="10" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" text-anchor="end">${formatSpeed(speedVal)}</text>
            `;
        });

        let timeSvg = '';
        const timeFractions = [0, 0.25, 0.5, 0.75, 1.0];
        timeFractions.forEach(frac => {
            const idx = Math.min(Math.floor(frac * (samples.length - 1)), samples.length - 1);
            if (idx >= 0 && samples[idx]) {
                const x = padLeft + (idx / Math.max(samples.length - 1, 1)) * plotW;
                const s = samples[idx];
                const d = new Date(s.timestamp * 1000);
                const timeStr = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
                timeSvg += `
                    <line x1="${x.toFixed(1)}" y1="${padTop + plotH}" x2="${x.toFixed(1)}" y2="${padTop + plotH + 4}" stroke="rgba(255, 255, 255, 0.15)" stroke-width="1"/>
                    <text x="${x.toFixed(1)}" y="${padTop + plotH + 18}" fill="#64748b" font-size="10" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" text-anchor="middle">${timeStr}</text>
                `;
            }
        });

        const rxPoints = [];
        const txPoints = [];
        const dataCoords = [];
        const step = plotW / Math.max(samples.length - 1, 1);

        samples.forEach((s, i) => {
            const x = padLeft + i * step;
            const yRx = padTop + plotH - ((s.rx_speed_bps / maxSpeed) * plotH);
            const yTx = padTop + plotH - ((s.tx_speed_bps / maxSpeed) * plotH);
            rxPoints.push(`${x.toFixed(1)},${yRx.toFixed(1)}`);
            txPoints.push(`${x.toFixed(1)},${yTx.toFixed(1)}`);
            dataCoords.push({ x, yRx, yTx, sample: s });
        });

        const rxD = 'M ' + rxPoints.join(' L ');
        const txD = 'M ' + txPoints.join(' L ');
        const rxArea = rxD + ` L ${(padLeft + plotW).toFixed(1)},${(padTop + plotH).toFixed(1)} L ${padLeft.toFixed(1)},${(padTop + plotH).toFixed(1)} Z`;
        const txArea = txD + ` L ${(padLeft + plotW).toFixed(1)},${(padTop + plotH).toFixed(1)} L ${padLeft.toFixed(1)},${(padTop + plotH).toFixed(1)} Z`;

        svg.innerHTML = `
            <defs>
                <linearGradient id="rxGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stop-color="#10b981" stop-opacity="0.38"/>
                    <stop offset="100%" stop-color="#10b981" stop-opacity="0.0"/>
                </linearGradient>
                <linearGradient id="txGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stop-color="#a855f7" stop-opacity="0.38"/>
                    <stop offset="100%" stop-color="#a855f7" stop-opacity="0.0"/>
                </linearGradient>
            </defs>
            ${gridSvg}
            ${timeSvg}
            <path d="${rxArea}" fill="url(#rxGrad)"/>
            <path d="${txArea}" fill="url(#txGrad)"/>
            <path d="${rxD}" fill="none" stroke="#10b981" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
            <path d="${txD}" fill="none" stroke="#a855f7" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
            <g id="chart-hover-group" style="display: none;">
                <line id="chart-hover-line" x1="0" y1="${padTop}" x2="0" y2="${padTop + plotH}" stroke="rgba(255, 255, 255, 0.45)" stroke-dasharray="3 3" stroke-width="1.5"/>
                <circle id="chart-dot-rx" cx="0" cy="0" r="4.5" fill="#10b981" stroke="#ffffff" stroke-width="2"/>
                <circle id="chart-dot-tx" cx="0" cy="0" r="4.5" fill="#a855f7" stroke="#ffffff" stroke-width="2"/>
            </g>
        `;

        state.bandwidthChartState = { samples, dataCoords, padLeft, padRight, padTop, padBottom, plotW, plotH, w, h, step };

        if (!wrapper.dataset.hoverBound) {
            wrapper.dataset.hoverBound = 'true';

            wrapper.addEventListener('mousemove', (e) => {
                const cs = state.bandwidthChartState;
                if (!cs || cs.dataCoords.length === 0) return;
                const rect = wrapper.getBoundingClientRect();
                const mouseX = e.clientX - rect.left;
                const mouseY = e.clientY - rect.top;

                const scaleX = cs.w / rect.width;
                const svgMouseX = mouseX * scaleX;

                let nearestIdx = Math.round((svgMouseX - cs.padLeft) / cs.step);
                nearestIdx = Math.max(0, Math.min(nearestIdx, cs.dataCoords.length - 1));
                const pt = cs.dataCoords[nearestIdx];

                const hoverGroup = document.getElementById('chart-hover-group');
                const hoverLine = document.getElementById('chart-hover-line');
                const dotRx = document.getElementById('chart-dot-rx');
                const dotTx = document.getElementById('chart-dot-tx');

                if (hoverGroup && hoverLine && dotRx && dotTx) {
                    hoverGroup.style.display = 'block';
                    hoverLine.setAttribute('x1', pt.x.toFixed(1));
                    hoverLine.setAttribute('x2', pt.x.toFixed(1));
                    dotRx.setAttribute('cx', pt.x.toFixed(1));
                    dotRx.setAttribute('cy', pt.yRx.toFixed(1));
                    dotTx.setAttribute('cx', pt.x.toFixed(1));
                    dotTx.setAttribute('cy', pt.yTx.toFixed(1));
                }

                if (tooltip) {
                    const timeStr = new Date(pt.sample.timestamp * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
                    const elapsedMins = Math.max(0, Math.floor((Date.now() / 1000 - pt.sample.timestamp) / 60));
                    const agoStr = elapsedMins === 0 ? 'Just now' : `${elapsedMins}m ago`;

                    tooltip.innerHTML = `
                        <div class="chart-tooltip-time">
                            <span style="font-weight: 600; color: #f8fafc;">🕒 ${timeStr}</span>
                            <span style="color: #94a3b8; font-size: 0.72rem;">${agoStr}</span>
                        </div>
                        <div class="chart-tooltip-row">
                            <span class="chart-tooltip-label" style="color: var(--accent-green);">
                                <span class="chart-dot" style="background: var(--accent-green);"></span> Inbound (Rx):
                            </span>
                            <strong style="color: var(--accent-green); margin-left: 0.75rem;">${formatSpeed(pt.sample.rx_speed_bps)}</strong>
                        </div>
                        <div class="chart-tooltip-row">
                            <span class="chart-tooltip-label" style="color: var(--accent-purple);">
                                <span class="chart-dot" style="background: var(--accent-purple);"></span> Outbound (Tx):
                            </span>
                            <strong style="color: var(--accent-purple); margin-left: 0.75rem;">${formatSpeed(pt.sample.tx_speed_bps)}</strong>
                        </div>
                    `;

                    tooltip.style.display = 'block';

                    const tooltipW = tooltip.offsetWidth || 185;
                    const tooltipH = tooltip.offsetHeight || 75;

                    let left = mouseX + 15;
                    if (left + tooltipW > rect.width - 12) {
                        left = mouseX - tooltipW - 15;
                    }
                    left = Math.max(8, Math.min(left, rect.width - tooltipW - 8));

                    let top = mouseY - tooltipH - 12;
                    if (top < 8) {
                        top = mouseY + 18;
                    }
                    top = Math.max(8, Math.min(top, rect.height - tooltipH - 8));

                    tooltip.style.left = `${Math.round(left)}px`;
                    tooltip.style.top = `${Math.round(top)}px`;
                    tooltip.style.transform = 'none';
                }
            });

            wrapper.addEventListener('mouseleave', () => {
                const hoverGroup = document.getElementById('chart-hover-group');
                if (hoverGroup) hoverGroup.style.display = 'none';
                if (tooltip) tooltip.style.display = 'none';
            });
        }
    } catch (err) {
        console.error('Chart error:', err);
    }
}
