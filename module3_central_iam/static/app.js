/**
 * Module 3 Frontend App:
 * Manages Multi-Site Config, Script Versioning & Rollback, IAM Auth,
 * and Live Traffic Inspector over WebSocket.
 */

function switchTab(tabId) {
    document.querySelectorAll('.tab-pane').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
    document.getElementById(tabId).classList.add('active');
    event.currentTarget.classList.add('active');
}

// ==============================================================================
// 1. LIVE TRAFFIC INSPECTOR (WEBSOCKET)
// ==============================================================================
function initInspectorWS() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws/inspector`;
    const indicator = document.getElementById('ws-indicator');

    const ws = new WebSocket(wsUrl);

    ws.onopen = () => {
        indicator.innerHTML = '<span class="dot"></span> INSPECTOR LIVE';
        indicator.classList.add('connected');
    };

    ws.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);
            if (data.type === 'TRAFFIC_EVENT') {
                renderTrafficEvent(data.event, true);
            } else if (data.type === 'INIT_HISTORY') {
                const container = document.getElementById('inspector-container');
                container.innerHTML = '';
                if (!data.history || data.history.length === 0) {
                    container.innerHTML = '<div class="empty-inspector">Chưa có request nào đi qua Proxy. Hãy gửi request qua cổng 8001 để soi chi tiết!</div>';
                } else {
                    data.history.forEach(evt => renderTrafficEvent(evt, false));
                }
            }
        } catch (e) {
            console.error('WS Error:', e);
        }
    };

    ws.onclose = () => {
        indicator.innerHTML = '<span class="dot"></span> DISCONNECTED';
        indicator.classList.remove('connected');
        setTimeout(initInspectorWS, 2500);
    };
}

function renderTrafficEvent(evt, prepend = true) {
    const container = document.getElementById('inspector-container');
    const emptyNotice = container.querySelector('.empty-inspector');
    if (emptyNotice) emptyNotice.remove();

    const orig = evt.original || {};
    const mod = evt.modified || {};

    const card = document.createElement('div');
    card.className = 'inspector-card';
    card.innerHTML = `
        <div class="inspector-header">
            <div>
                <strong style="color: #38bdf8;">[${evt.method}]</strong>
                <span>${escapeHtml(evt.url)}</span>
                <span style="color: #94a3b8; font-size: 11px;">(Site: ${evt.site_id})</span>
            </div>
            <div style="color: #94a3b8; font-size: 11px;">${evt.timestamp}</div>
        </div>
        <div class="side-by-side">
            <div class="side-box original">
                <span class="box-title" style="color: #f59e0b;">📦 ORIGINAL (FROM TARGET BACKEND)</span>
                <div style="font-size: 12px; margin-bottom: 4px;">Status Code: <strong>${orig.status_code || 200}</strong></div>
                <div class="code-block"><strong>HEADERS:</strong>\n${escapeHtml(JSON.stringify(orig.headers, null, 2))}</div>
                <div class="code-block" style="margin-top: 6px;"><strong>BODY SNIPPET:</strong>\n${escapeHtml(orig.body_snippet || '(empty)')}</div>
            </div>
            <div class="side-box modified">
                <span class="box-title" style="color: #06b6d4;">✨ MODIFIED (BY MODULE 2 SCRIPT SANDBOX)</span>
                <div style="font-size: 12px; margin-bottom: 4px;">Status Code: <strong>${mod.status_code || 200}</strong></div>
                <div class="code-block"><strong>HEADERS:</strong>\n${escapeHtml(JSON.stringify(mod.headers, null, 2))}</div>
                <div class="code-block" style="margin-top: 6px;"><strong>BODY SNIPPET:</strong>\n${escapeHtml(mod.body_snippet || '(empty)')}</div>
            </div>
        </div>
    `;

    if (prepend && container.firstChild) {
        container.insertBefore(card, container.firstChild);
    } else {
        container.appendChild(card);
    }
}

// ==============================================================================
// 2. MULTI-SITE ROUTING
// ==============================================================================
async function loadSites() {
    try {
        const res = await fetch('/api/v1/config/sites');
        const data = await res.json();
        const tbody = document.getElementById('sites-tbody');
        tbody.innerHTML = '';
        (data.sites || []).forEach(site => {
            const cred = site.credential_injection?.enabled ? `<span style="color:#10b981;">Enabled (${site.credential_injection.target_header})</span>` : 'Disabled';
            const auth = site.require_auth ? '<span style="color:#f59e0b;">Yes (RBAC)</span>' : 'No';
            tbody.innerHTML += `
                <tr>
                    <td><strong>${site.site_id}</strong></td>
                    <td style="color:#38bdf8;">${site.path_prefix}</td>
                    <td>${site.target_url}</td>
                    <td><code>${site.script_name || 'None'}</code></td>
                    <td>${auth}</td>
                    <td>${cred}</td>
                    <td>
                        <button class="btn btn-secondary btn-sm" onclick="deleteSite('${site.site_id}')">Xóa</button>
                    </td>
                </tr>
            `;
        });
    } catch (e) {
        console.error('Failed to load sites:', e);
    }
}

async function deleteSite(siteId) {
    if (!confirm(`Xóa cấu hình site ${siteId}?`)) return;
    await fetch(`/api/v1/config/sites/${siteId}`, { method: 'DELETE' });
    loadSites();
}

// ==============================================================================
// 3. SCRIPT VERSIONING & ROLLBACK
// ==============================================================================
async function loadScriptHistory() {
    const scriptName = document.getElementById('script-name-input').value.trim();
    if (!scriptName) return;
    try {
        const res = await fetch(`/api/v1/config/scripts/${scriptName}/history`);
        const data = await res.json();
        const list = document.getElementById('version-list');
        list.innerHTML = '';
        if (!data.history || data.history.length === 0) {
            list.innerHTML = '<p class="text-muted">Chưa có phiên bản nào cho script này.</p>';
            return;
        }
        data.history.slice().reverse().forEach(v => {
            list.innerHTML += `
                <div class="version-item">
                    <div>
                        <strong style="color: #06b6d4;">Version ${v.version}</strong>
                        <div style="font-size: 11px; color: #94a3b8;">Tạo bởi: ${v.author} lúc ${v.created_at}</div>
                    </div>
                    <button class="btn btn-secondary btn-sm" onclick="rollbackScript('${v.script_name}', ${v.version})">Rollback to v${v.version}</button>
                </div>
            `;
        });
    } catch (e) {
        console.error('Failed to load script history:', e);
    }
}

async function saveNewScriptVersion() {
    const scriptName = document.getElementById('script-name-input').value.trim();
    const scriptContent = document.getElementById('script-code-input').value;
    if (!scriptName || !scriptContent) {
        alert('Vui lòng nhập tên script và mã nguồn!');
        return;
    }
    const res = await fetch('/api/v1/config/scripts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ script_name: scriptName, script_content: scriptContent, author: 'admin_ui' })
    });
    if (res.ok) {
        alert('Đã lưu phiên bản mới thành công!');
        loadScriptHistory();
    }
}

async function rollbackScript(scriptName, targetVer) {
    if (!confirm(`Xác nhận Rollback script ${scriptName} về phiên bản v${targetVer}?`)) return;
    const res = await fetch('/api/v1/config/scripts/rollback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ script_name: scriptName, target_version: targetVer })
    });
    if (res.ok) {
        alert(`Đã Rollback về v${targetVer} thành công!`);
        loadScriptHistory();
    }
}

// ==============================================================================
// 4. IAM & AUTH
// ==============================================================================
async function performLogin() {
    const u = document.getElementById('login-username').value.trim();
    const p = document.getElementById('login-password').value.trim();
    const otp = document.getElementById('login-otp').value.trim();

    try {
        const res = await fetch('/api/v1/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: u, password: p, otp: otp })
        });
        const data = await res.json();
        if (res.ok) {
            document.getElementById('auth-status').innerText = `${data.auth.user_id.toUpperCase()} (${data.auth.role})`;
            document.getElementById('jwt-display-box').style.display = 'block';
            document.getElementById('jwt-token-val').value = data.auth.token;
            document.getElementById('jwt-claims-val').innerText = `Claims: Role=${data.auth.role} | Tier=${data.auth.quota_tier}`;
            alert(`Đăng nhập thành công! User: ${data.auth.user_id} (${data.auth.role})`);
        } else {
            alert('Đăng nhập thất bại: ' + (data.detail || 'Lỗi'));
        }
    } catch (e) {
        alert('Lỗi kết nối IAM: ' + e);
    }
}

async function loadUsers() {
    try {
        const res = await fetch('/api/v1/auth/users');
        const data = await res.json();
        const box = document.getElementById('users-list-box');
        box.innerHTML = '';
        (data.users || []).forEach(u => {
            box.innerHTML += `
                <div style="padding: 8px; border-bottom: 1px solid #1f293d; display: flex; justify-content: space-between; font-size: 12px;">
                    <div><strong>${u.user_id}</strong> <span style="color: #94a3b8;">(Tier: ${u.quota_tier})</span></div>
                    <span style="color: #38bdf8; font-weight: bold;">ROLE: ${u.role}</span>
                </div>
            `;
        });
    } catch (e) {
        console.error('Failed to load users:', e);
    }
}

function escapeHtml(str) {
    if (!str) return '';
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

window.onload = () => {
    initInspectorWS();
    loadSites();
    loadUsers();
};
