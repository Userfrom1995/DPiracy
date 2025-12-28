// Get connection ID from URL path
const pathParts = window.location.pathname.split('/');
let connectionId = pathParts[pathParts.length - 1] || 'unknown';

// URL decode the connection ID in case it contains special characters
try {
    connectionId = decodeURIComponent(connectionId);
} catch (e) {
    console.warn('Failed to decode connection ID:', connectionId);
}

function loadConnectionDetails() {
    fetch('/api/connection/' + encodeURIComponent(connectionId) + '/details')
        .then(response => response.json())
        .then(data => {
            // Update title
            document.getElementById('connection-title').textContent = connectionId;

            const container = document.getElementById('json-viewer');
            if (data.error) {
                container.innerHTML = '<div class="muted">Connection not found</div>';
                return;
            }

            if (data.raw_analysis) {
                showJsonAnalysis(data.raw_analysis);
                const btn = document.getElementById('expand-btn');
                if (btn) btn.textContent = 'Collapse All';
            } else if (data.analysis_error) {
                container.innerHTML = '<div class="muted">⚠️ Analysis Error: ' + data.analysis_error + '</div>';
            } else {
                container.innerHTML = '<div class="muted">No analysis data available yet. Analysis starts after 100+ packets.</div>';
            }
        })
        .catch(error => {
            console.error('Error loading connection details:', error);
            const container = document.getElementById('json-viewer');
            container.innerHTML = '<div class="muted">Error loading data</div>';
        });
}

function showJsonAnalysis(jsonData) {
    window.currentJsonData = jsonData;
    const viewer = document.getElementById('json-viewer');
    viewer.innerHTML = formatJsonWithColors(jsonData);
}

function toggleJsonExpansion() {
    const btn = document.getElementById('expand-btn');
    const viewer = document.getElementById('json-viewer');

    if (!window.currentJsonData) return;

    if (btn.textContent === 'Collapse All') {
        viewer.innerHTML = formatJsonCollapsed(window.currentJsonData);
        btn.textContent = 'Expand All';
    } else {
        viewer.innerHTML = formatJsonWithColors(window.currentJsonData);
        btn.textContent = 'Collapse All';
    }
}

function copyJsonToClipboard() {
    if (!window.currentJsonData) return;
    const jsonString = JSON.stringify(window.currentJsonData, null, 2);
    navigator.clipboard.writeText(jsonString).then(() => {
        const btn = document.activeElement;
        if (btn && btn.classList.contains('btn')) {
            const originalText = btn.textContent;
            btn.textContent = 'Copied!';
            btn.style.background = '#284';
            setTimeout(() => {
                btn.textContent = originalText;
                btn.style.background = '#2a2a2a';
            }, 1200);
        }
    });
}

function formatJsonCollapsed(obj, indent = 0) {
    const indentStr = '  '.repeat(indent);
    let html = '';

    if (Array.isArray(obj)) {
        if (obj.length === 0) {
            html += '<span style="color: #ff6b6b;">[]</span>';
        } else {
            html += '<span style="color: #ff6b6b;">[</span> <span style="color: #6c7086;">(' + obj.length + ' items)</span> <span style="color: #ff6b6b;">]</span>';
        }
    } else if (typeof obj === 'object' && obj !== null) {
        const keys = Object.keys(obj);
        if (keys.length === 0) {
            html += '<span style="color: #ff6b6b;">{}</span>';
        } else {
            html += '<span style="color: #ff6b6b;">{</span> <span style="color: #6c7086;">(' + keys.length + ' fields)</span> <span style="color: #ff6b6b;">}</span>';
        }
    } else if (typeof obj === 'string') {
        let displayStr = escapeHtml(obj);
        if (displayStr.length > 50) {
            displayStr = displayStr.substring(0, 50) + '...';
        }
        html += '<span style="color: #95e1d3;">"' + displayStr + '"</span>';
    } else if (typeof obj === 'number') {
        html += '<span style="color: #fce38a;">' + obj + '</span>';
    } else if (typeof obj === 'boolean') {
        html += '<span style="color: #f38ba8;">' + obj + '</span>';
    } else if (obj === null) {
        html += '<span style="color: #6c7086;">null</span>';
    }

    return html;
}

function formatJsonWithColors(obj, indent = 0) {
    const indentStr = '  '.repeat(indent);
    let html = '';

    if (Array.isArray(obj)) {
        if (obj.length === 0) {
            html += '<span style="color: #ff6b6b;">[]</span>';
        } else {
            html += '<span style="color: #ff6b6b;">[</span>\n';
            obj.forEach((item, index) => {
                html += indentStr + '  ' + formatJsonWithColors(item, indent + 1);
                if (index < obj.length - 1) html += '<span style="color: #ff6b6b;">,</span>';
                html += '\n';
            });
            html += indentStr + '<span style="color: #ff6b6b;">]</span>';
        }
    } else if (typeof obj === 'object' && obj !== null) {
        const keys = Object.keys(obj);
        if (keys.length === 0) {
            html += '<span style="color: #ff6b6b;">{}</span>';
        } else {
            html += '<span style="color: #ff6b6b;">{</span>\n';
            keys.forEach((key, index) => {
                html += indentStr + '  <span style="color: #4ecdc4;">"' + escapeHtml(key) + '"</span>: ';
                html += formatJsonWithColors(obj[key], indent + 1);
                if (index < keys.length - 1) html += '<span style="color: #ff6b6b;">,</span>';
                html += '\n';
            });
            html += indentStr + '<span style="color: #ff6b6b;">}</span>';
        }
    } else if (typeof obj === 'string') {
        let displayStr = escapeHtml(obj);
        if (displayStr.length > 80) {
            displayStr = displayStr.substring(0, 80) + '...';
        }
        html += '<span style="color: #95e1d3;">"' + displayStr + '"</span>';
    } else if (typeof obj === 'number') {
        html += '<span style="color: #fce38a;">' + obj + '</span>';
    } else if (typeof obj === 'boolean') {
        html += '<span style="color: #f38ba8;">' + obj + '</span>';
    } else if (obj === null) {
        html += '<span style="color: #6c7086;">null</span>';
    }

    return html;
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// Initialize
document.addEventListener('DOMContentLoaded', function() {
    // Update title with connection ID
    document.getElementById('connection-title').textContent = connectionId;

    // Initial load + refresh
    loadConnectionDetails();
    setInterval(loadConnectionDetails, 5000);
});