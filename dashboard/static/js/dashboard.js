// Dynamic port will be set by the server
const PORT = window.location.port || 8080;
const ws = new WebSocket('ws://localhost:' + PORT + '/ws');

ws.onmessage = function(event) {
    const message = JSON.parse(event.data);
    if (message.type === 'initial_data' || message.type === 'update') {
        updateDashboard(message.data);
    }
};

function updateDashboard(data) {
    // Update stats
    document.getElementById('total-packets').textContent = formatNumber(data.Stats.current.total_packets || 0);
    document.getElementById('total-bytes').textContent = formatBytes(data.Stats.current.total_bytes || 0);

    if (data.Stats.current.timestamp) {
        const date = new Date(data.Stats.current.timestamp * 1000);
        document.getElementById('last-update').textContent = date.toLocaleTimeString();
    }

    // Update status
    const statusDot = document.getElementById('status-dot');
    const statusText = document.getElementById('status-text');
    if (data.IsActive) {
        statusDot.className = 'status-dot active';
        statusText.textContent = 'Receiving Data';
    } else {
        statusDot.className = 'status-dot inactive';
        statusText.textContent = 'Waiting for data...';
    }

    // Update protocols
    updateProtocols(data.Stats.protocols || {});

    // Update connections
    updateConnections(data.Connections.top_connections || []);
}

function updateProtocols(protocols) {
    const protocolsDiv = document.getElementById('protocols');
    const total = (protocols.HTTP || 0) + (protocols.HTTPS || 0) + (protocols.DNS || 0) + (protocols.TCP || 0) + (protocols.UDP || 0) + (protocols.ICMP || 0) + (protocols.IPv6 || 0) + (protocols.ARP || 0) + (protocols.OTHER || 0);

    const protocolList = [
        {name: 'HTTP', count: protocols.HTTP || 0, color: '#ff6b6b'},
        {name: 'HTTPS', count: protocols.HTTPS || 0, color: '#4ecdc4'},
        {name: 'DNS', count: protocols.DNS || 0, color: '#45b7d1'},
        {name: 'TCP', count: protocols.TCP || 0, color: '#96ceb4'},
        {name: 'UDP', count: protocols.UDP || 0, color: '#ffeaa7'},
        {name: 'ICMP', count: protocols.ICMP || 0, color: '#74b9ff'},
        {name: 'IPv6', count: protocols.IPv6 || 0, color: '#fd79a8'},
        {name: 'ARP', count: protocols.ARP || 0, color: '#fdcb6e'},
        {name: 'OTHER', count: protocols.OTHER || 0, color: '#6c5ce7'}
    ];

    protocolsDiv.innerHTML = protocolList.map(proto => {
        const percentage = total > 0 ? (proto.count / total * 100) : 0;
        return `
            <div style="margin: 10px 0;">
                <div style="display: flex; justify-content: space-between;">
                    <span>${proto.name}</span>
                    <span>${formatNumber(proto.count)} (${percentage.toFixed(1)}%)</span>
                </div>
                <div class="protocol-bar">
                    <div class="protocol-fill" style="width: ${percentage}%; background: ${proto.color};"></div>
                </div>
            </div>
        `;
    }).join('');
}

function updateConnections(connections) {
    const tbody = document.querySelector('#connections-table tbody');

    if (connections.length === 0) {
        tbody.innerHTML = '<tr><td colspan="9">No connections detected yet...</td></tr>';
        return;
    }

    tbody.innerHTML = connections.map(conn => {
        const status = conn.is_active ? '🟢 Active' : '🔴 Inactive';
        const application = conn.application && conn.application !== 'Unknown' ? conn.application : conn.dst_ip;
        const protocol = conn.detailed_protocol || conn.protocol;

        // Display domain with tooltip for full readability
        let domainDisplay = '';
        if (conn.dst_domain && conn.dst_domain !== conn.dst_ip) {
            domainDisplay = `<div class="domain-name" title="${conn.dst_domain}">${conn.dst_domain}</div>`;
        }

        const detailsButton = conn.analysis_count > 0 ?
            `<button onclick="showDetails('${conn.dst_ip}:${conn.dst_port}')">View</button>` :
            `<span class="analyzing">Analyzing...</span>`;

        return `
            <tr>
                <td>${status}</td>
                <td>${conn.src_ip}</td>
                <td>
                    ${conn.dst_ip}
                    ${domainDisplay}
                </td>
                <td>${application}</td>
                <td>${protocol}</td>
                <td>${conn.device_port || conn.src_port}</td>
                <td>${conn.server_port || conn.dst_port}</td>
                <td>${formatNumber(conn.packet_count)}</td>
                <td class="text-center">${detailsButton}</td>
            </tr>
        `;
    }).join('');
}

function formatNumber(num) {
    if (num < 1000) return num.toString();
    if (num < 1000000) return (num/1000).toFixed(1) + 'K';
    return (num/1000000).toFixed(1) + 'M';
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function showDetails(connectionId) {
    // Open details in a new window/tab
    window.open('/connection/' + encodeURIComponent(connectionId), '_blank', 'width=800,height=600');
}