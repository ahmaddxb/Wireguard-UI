import { apiFetch } from './api.js';

export async function loadTopology() {
    try {
        const res = await apiFetch('/api/topology');
        if (!res.ok) return;
        const data = await res.json();

        const svg = document.getElementById('topology-svg');
        if (!svg) return;
        svg.innerHTML = '';

        const width = svg.clientWidth || 960;
        const height = svg.clientHeight || 760;
        const centerX = width / 2;
        const centerY = height / 2;

        const defs = document.createElementNS('http://www.w3.org/2000/svg', 'defs');
        defs.innerHTML = `
            <filter id="glow-hub" x="-50%" y="-50%" width="200%" height="200%">
                <feGaussianBlur stdDeviation="5" result="blur" />
                <feComposite in="SourceGraphic" in2="blur" operator="over" />
            </filter>
        `;
        svg.appendChild(defs);

        const hubNodes = data.nodes.filter(n => n.node_type === 'hub');
        const otherNodes = data.nodes.filter(n => n.node_type !== 'hub');

        // Position hubs: single hub at center, multiple hubs spaced horizontally near center
        const hubCoords = new Map();
        if (hubNodes.length === 1) {
            hubCoords.set(hubNodes[0].id, { x: centerX, y: centerY });
        } else if (hubNodes.length > 1) {
            const spread = Math.min(260, width * 0.25);
            hubNodes.forEach((hub, idx) => {
                const offset = (idx - (hubNodes.length - 1) / 2) * spread;
                hubCoords.set(hub.id, { x: centerX + offset, y: centerY });
            });
        }

        const count = otherNodes.length;
        const radius = Math.min((width / 2) - 150, (height / 2) - 120, Math.max(220, 170 + count * 10));

        const peerPositions = otherNodes.map((node, idx) => {
            const angle = (idx / Math.max(1, otherNodes.length)) * 2 * Math.PI - Math.PI / 2;
            return {
                node,
                angle,
                x: centerX + radius * Math.cos(angle),
                y: centerY + radius * Math.sin(angle),
            };
        });

        const peerCoords = new Map(peerPositions.map(p => [p.node.id, p]));

        // Draw Links using actual source hub coordinates
        data.links.forEach(link => {
            const srcPos = hubCoords.get(link.source) || { x: centerX, y: centerY };
            const dstPos = peerCoords.get(link.target);
            if (!dstPos) return;

            const isOnline = dstPos.node.status === 'online';
            const isOffline = dstPos.node.status === 'offline';
            const color = isOnline ? '#6366f1' : (isOffline ? '#ef4444' : '#64748b');

            const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
            line.setAttribute('x1', srcPos.x);
            line.setAttribute('y1', srcPos.y);
            line.setAttribute('x2', dstPos.x);
            line.setAttribute('y2', dstPos.y);
            line.setAttribute('stroke', color);
            line.setAttribute('stroke-width', isOnline ? '2.5' : '1.5');
            line.setAttribute('stroke-dasharray', isOnline ? '6 4' : '3 3');
            line.setAttribute('opacity', isOnline ? '0.85' : (isOffline ? '0.5' : '0.25'));
            line.setAttribute('class', isOnline ? 'pulse-line' : '');
            svg.appendChild(line);
        });

        // Draw Connected Peer Nodes
        peerPositions.forEach(({ node, x, y, angle }) => {
            const color = node.status === 'offline'
                ? '#ef4444'
                : (node.status === 'disabled' ? '#64748b' : (node.node_type === 'site' ? '#a855f7' : '#10b981'));
            const details = node.status === 'offline' ? `${node.details} • Offline` : node.details;
            drawNode(svg, x, y, node.label, details, color, false, angle, node.status);
        });

        // Draw Hub Nodes
        hubNodes.forEach(hub => {
            const pos = hubCoords.get(hub.id) || { x: centerX, y: centerY };
            drawNode(svg, pos.x, pos.y, hub.label, hub.details || `WireGuard Interface (${hub.id})`, '#6366f1', true, 0, hub.status);
        });
    } catch (err) {
        console.error('Topology load error:', err);
    }
}

export function drawNode(svg, x, y, titleText, detailsText, color, isHub, angle, status) {
    const group = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    group.setAttribute('class', 'topology-node-group');

    if (isHub || status === 'online') {
        const ring = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
        ring.setAttribute('cx', x);
        ring.setAttribute('cy', y);
        ring.setAttribute('r', isHub ? '32' : '22');
        ring.setAttribute('fill', 'none');
        ring.setAttribute('stroke', color);
        ring.setAttribute('stroke-width', '2');
        ring.setAttribute('class', 'ping-ring');
        group.appendChild(ring);
    }

    const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    circle.setAttribute('cx', x);
    circle.setAttribute('cy', y);
    circle.setAttribute('r', isHub ? '24' : '16');
    circle.setAttribute('fill', color);
    circle.setAttribute('stroke', '#ffffff');
    circle.setAttribute('stroke-width', '2.5');
    if (isHub) circle.setAttribute('filter', 'url(#glow-hub)');
    group.appendChild(circle);

    const icon = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    icon.setAttribute('x', x);
    icon.setAttribute('y', y + (isHub ? 5 : 4));
    icon.setAttribute('text-anchor', 'middle');
    icon.setAttribute('fill', '#ffffff');
    icon.setAttribute('font-size', isHub ? '14' : '10');
    icon.setAttribute('font-weight', 'bold');
    icon.textContent = isHub ? '⚡' : (color === '#a855f7' ? '🌐' : (color === '#ef4444' ? '🔴' : '📱'));
    group.appendChild(icon);

    let labelY = y;
    let labelX = x;
    const sinAngle = Math.sin(angle);
    const cosAngle = Math.cos(angle);

    if (isHub) {
        labelY = y + 44;
    } else if (sinAngle < -0.4) {
        labelY = y - 30;
    } else if (sinAngle > 0.4) {
        labelY = y + 34;
    } else if (cosAngle < 0) {
        labelX = x - 22;
        labelY = y + 4;
    } else {
        labelX = x + 22;
        labelY = y + 4;
    }

    const textGroup = document.createElementNS('http://www.w3.org/2000/svg', 'g');

    const bgRect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    bgRect.setAttribute('fill', 'rgba(15, 23, 42, 0.92)');
    bgRect.setAttribute('stroke', 'rgba(255, 255, 255, 0.15)');
    bgRect.setAttribute('stroke-width', '1');
    bgRect.setAttribute('rx', '6');

    const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    text.setAttribute('x', labelX);
    text.setAttribute('y', labelY);
    text.setAttribute('text-anchor', labelX === x ? 'middle' : (cosAngle < 0 ? 'end' : 'start'));

    const tspanTitle = document.createElementNS('http://www.w3.org/2000/svg', 'tspan');
    tspanTitle.setAttribute('x', labelX);
    tspanTitle.setAttribute('dy', '0');
    tspanTitle.setAttribute('font-size', '12');
    tspanTitle.setAttribute('font-weight', '700');
    tspanTitle.setAttribute('fill', '#f8fafc');
    tspanTitle.textContent = titleText;
    text.appendChild(tspanTitle);

    if (detailsText) {
        const formattedDetails = detailsText.replace(/,/g, '  •');
        const tspanDetails = document.createElementNS('http://www.w3.org/2000/svg', 'tspan');
        tspanDetails.setAttribute('x', labelX);
        tspanDetails.setAttribute('dy', '15');
        tspanDetails.setAttribute('font-size', '10');
        tspanDetails.setAttribute('font-weight', '500');
        tspanDetails.setAttribute('fill', '#94a3b8');
        tspanDetails.textContent = formattedDetails;
        text.appendChild(tspanDetails);
    }

    textGroup.appendChild(bgRect);
    textGroup.appendChild(text);
    group.appendChild(textGroup);
    svg.appendChild(group);

    requestAnimationFrame(() => {
        try {
            const bbox = text.getBBox();
            const padX = 8;
            const padY = 4;
            bgRect.setAttribute('x', bbox.x - padX);
            bgRect.setAttribute('y', bbox.y - padY);
            bgRect.setAttribute('width', bbox.width + padX * 2);
            bgRect.setAttribute('height', bbox.height + padY * 2);
        } catch {
            // SVG fallback
        }
    });
}
