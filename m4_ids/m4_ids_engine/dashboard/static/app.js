/**
 * Security Operations Center (SOC) - Real-time Dashboard App.
 * Handles WebSocket alert stream, World Threat Radar Canvas, and Blacklist management.
 */

// State
let stats = {
    total_requests: 0,
    total_attacks: 0,
    active_blocked_ips: 0,
    attacks_by_type: { SQL_INJECTION: 0, XSS: 0, PATH_TRAVERSAL: 0, BRUTE_FORCE: 0, RATE_ANOMALY: 0 },
    attacks_by_severity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
};

let alerts = [];
let blacklist = [];
let attackPoints = [];

// System Clock
setInterval(() => {
    const now = new Date();
    document.getElementById("system-clock").innerText = now.toUTCString().split(" ")[4] + " UTC";
}, 1000);

// ==============================================================================
// WEBSOCKET REAL-TIME CONNECTION
// ==============================================================================
function initWebSocket() {
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//${window.location.host}/ws/alerts`;
    const wsStatusText = document.getElementById("ws-status-text");
    const wsDot = document.querySelector("#ws-status .status-dot");

    const ws = new WebSocket(wsUrl);

    ws.onopen = () => {
        wsStatusText.innerText = "IDS ENGINE LIVE";
        wsDot.classList.add("connected");
    };

    ws.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);
            handleWsMessage(data);
        } catch (e) {
            console.error("Error parsing WebSocket message:", e);
        }
    };

    ws.onclose = () => {
        wsStatusText.innerText = "DISCONNECTED - RECONNECTING...";
        wsDot.classList.remove("connected");
        setTimeout(initWebSocket, 2000);
    };

    ws.onerror = (err) => {
        console.warn("WebSocket error:", err);
    };
}

function handleWsMessage(data) {
    if (data.type === "INIT_DATA") {
        stats = data.stats || stats;
        alerts = data.alerts || [];
        blacklist = data.blacklist || [];
        updateUI();
    } else if (data.type === "NEW_ALERT") {
        if (data.stats) stats = data.stats;
        if (data.alert) {
            alerts.unshift(data.alert);
            if (alerts.length > 50) alerts.pop();
            // Thêm vào radar map
            registerAttackMapPoint(data.alert);
        }
        updateUI();
    } else if (data.type === "BLACKLIST_UPDATED") {
        if (data.stats) stats = data.stats;
        if (data.blacklist) blacklist = data.blacklist;
        updateBlacklistTable();
        updateKPICards();
    }
}

// ==============================================================================
// UI UPDATES
// ==============================================================================
function updateUI() {
    updateKPICards();
    updateBreakdownBars();
    updateAlertsTable();
    updateBlacklistTable();
}

function updateKPICards() {
    document.getElementById("kpi-requests").innerText = stats.total_requests.toLocaleString();
    document.getElementById("kpi-attacks").innerText = stats.total_attacks.toLocaleString();
    document.getElementById("kpi-blocked").innerText = (blacklist.length || stats.active_blocked_ips || 0).toLocaleString();
    document.getElementById("alert-counter-badge").innerText = `${alerts.length} Alerts`;
}

function updateBreakdownBars() {
    const total = stats.total_attacks || 1;
    const types = stats.attacks_by_type;

    const sqliPct = Math.round((types.SQL_INJECTION / total) * 100);
    const xssPct = Math.round((types.XSS / total) * 100);
    const travPct = Math.round((types.PATH_TRAVERSAL / total) * 100);
    const brutePct = Math.round((types.BRUTE_FORCE / total) * 100);
    const ratePct = Math.round((types.RATE_ANOMALY / total) * 100);

    document.getElementById("count-sqli").innerText = `${types.SQL_INJECTION} (${sqliPct}%)`;
    document.getElementById("bar-sqli").style.width = `${sqliPct}%`;

    document.getElementById("count-xss").innerText = `${types.XSS} (${xssPct}%)`;
    document.getElementById("bar-xss").style.width = `${xssPct}%`;

    document.getElementById("count-traversal").innerText = `${types.PATH_TRAVERSAL} (${travPct}%)`;
    document.getElementById("bar-traversal").style.width = `${travPct}%`;

    document.getElementById("count-brute").innerText = `${types.BRUTE_FORCE} (${brutePct}%)`;
    document.getElementById("bar-brute").style.width = `${brutePct}%`;

    document.getElementById("count-rate").innerText = `${types.RATE_ANOMALY} (${ratePct}%)`;
    document.getElementById("bar-rate").style.width = `${ratePct}%`;

    // Severity badges
    const sev = stats.attacks_by_severity;
    document.getElementById("sev-critical").innerText = `CRITICAL: ${sev.CRITICAL}`;
    document.getElementById("sev-high").innerText = `HIGH: ${sev.HIGH}`;
    document.getElementById("sev-medium").innerText = `MEDIUM: ${sev.MEDIUM}`;
}

function updateAlertsTable() {
    const tbody = document.getElementById("alerts-tbody");
    if (!alerts || alerts.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No attacks detected yet. Proxy traffic is clean.</td></tr>`;
        return;
    }

    tbody.innerHTML = alerts.map(a => {
        const timeShort = a.timestamp.split("T")[1]?.replace("Z", "") || a.timestamp;
        const sevClass = a.severity.toLowerCase();
        const typeClass = a.attack_type.toLowerCase().includes("sql") ? "sqli" :
                          a.attack_type.toLowerCase().includes("xss") ? "xss" :
                          a.attack_type.toLowerCase().includes("traversal") ? "traversal" :
                          a.attack_type.toLowerCase().includes("brute") ? "brute" : "rate";

        const ev = a.evidence || {};
        const urlSnippet = ev.url ? (ev.url.length > 55 ? ev.url.substring(0, 52) + "..." : ev.url) : "N/A";
        const matched = ev.matched_value ? ` | <code>${escapeHtml(ev.matched_value)}</code>` : "";

        return `
            <tr>
                <td style="color: #94a3b8;">${escapeHtml(timeShort)}</td>
                <td><strong style="color: #06b6d4;">${escapeHtml(a.client_ip)}</strong></td>
                <td><span class="type-pill ${typeClass}">${escapeHtml(a.attack_type)}</span></td>
                <td><span class="sev-badge ${escapeHtml(sevClass)}">${escapeHtml(a.severity)}</span></td>
                <td><span style="color: #cbd5e1;">${escapeHtml(urlSnippet)}</span>${matched}</td>
                <td>${a.blocked ? '<span class="badge-action-blocked">AUTO-BLOCKED</span>' : 'ALERT ONLY'}</td>
            </tr>
        `;
    }).join("");
}

function updateBlacklistTable() {
    const tbody = document.getElementById("blacklist-tbody");
    if (!blacklist || blacklist.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-state">Blacklist is currently empty.</td></tr>`;
        return;
    }

    tbody.innerHTML = blacklist.map(b => {
        const remaining = b.duration_seconds === 0 ? "PERMANENT" : `${b.remaining_seconds}s`;
        const blockedAt = b.blocked_at.split("T")[1]?.replace("Z", "") || b.blocked_at;
        return `
            <tr>
                <td><strong style="color: #ef4444;">${escapeHtml(b.ip)}</strong></td>
                <td style="max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(b.reason)}</td>
                <td><span class="type-pill sqli">${escapeHtml(b.attack_type)}</span></td>
                <td style="color: #94a3b8;">${escapeHtml(blockedAt)}</td>
                <td style="color: #f59e0b; font-weight: bold;">${escapeHtml(remaining)}</td>
                <td>
                    <button class="btn btn-danger btn-sm" data-unblock-ip="${escapeHtml(b.ip)}">UNBLOCK</button>
                </td>
            </tr>
        `;
    }).join("");
    for (const button of tbody.querySelectorAll("[data-unblock-ip]")) {
        button.addEventListener("click", () => unblockIp(button.dataset.unblockIp));
    }
}

async function unblockIp(ip) {
    const key = window.prompt("Module 4 admin API key");
    if (!key) return;
    try {
        const res = await fetch(`/api/v1/blacklist/${encodeURIComponent(ip)}`, {
            method: "DELETE", headers: { "X-API-Key": key }
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        fetchData();
    } catch (e) {
        alert("Failed to unblock IP: " + e.message);
    }
}

async function fetchData() {
    try {
        const [statsRes, alertsRes, blRes] = await Promise.all([
            fetch("/api/v1/stats"),
            fetch("/api/v1/alerts?limit=50"),
            fetch("/api/v1/blacklist")
        ]);
        if (statsRes.ok) stats = await statsRes.json();
        if (alertsRes.ok) {
            const data = await alertsRes.json();
            alerts = data.alerts || [];
            alerts.forEach(a => registerAttackMapPoint(a));
        }
        if (blRes.ok) {
            const data = await blRes.json();
            blacklist = data.blacklist || [];
        }
        updateUI();
    } catch (e) {
        console.warn("Error initial fetch:", e);
    }
}

// ==============================================================================
// WORLD ATTACK RADAR MAP CANVAS
// ==============================================================================
const canvas = document.getElementById("attackMapCanvas");
const ctx = canvas.getContext("2d");

function registerAttackMapPoint(alert) {
    const geo = alert.geo || { lat: 20, lng: 0, country: "Unknown" };
    // Project Lat/Lng to Canvas X/Y (Equirectangular)
    const x = ((geo.lng + 180) / 360) * canvas.width;
    const y = ((90 - geo.lat) / 180) * canvas.height;

    attackPoints.push({
        x: x,
        y: y,
        ip: alert.client_ip,
        type: alert.attack_type,
        country: geo.country,
        city: geo.city || "",
        radius: 4,
        maxRadius: 28,
        alpha: 1.0,
        createdAt: Date.now()
    });

    document.getElementById("map-target-info").innerText = 
        `🚨 ATTACK DETECTED: [${alert.attack_type}] from ${alert.client_ip} (${geo.city}, ${geo.country}) -> TARGET: PROXY CORE`;
}

// Render loop for attack radar map
function drawMap() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    // 1. Draw Grid lines
    ctx.strokeStyle = "rgba(6, 182, 212, 0.08)";
    ctx.lineWidth = 1;
    for (let x = 0; x < canvas.width; x += 60) {
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, canvas.height);
        ctx.stroke();
    }
    for (let y = 0; y < canvas.height; y += 45) {
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(canvas.width, y);
        ctx.stroke();
    }

    // 2. Target Server (Center Gateway / Proxy)
    const targetX = canvas.width / 2;
    const targetY = canvas.height / 2;
    ctx.fillStyle = "#06b6d4";
    ctx.beginPath();
    ctx.arc(targetX, targetY, 6, 0, Math.PI * 2);
    ctx.fill();

    ctx.fillStyle = "rgba(6, 182, 212, 0.7)";
    ctx.font = "10px JetBrains Mono";
    ctx.fillText("TRAEFIK PROXY CORE", targetX + 10, targetY + 3);

    // 3. Render animated attack points and pinging shockwaves
    const now = Date.now();
    for (let i = attackPoints.length - 1; i >= 0; i--) {
        const pt = attackPoints[i];
        const age = (now - pt.createdAt) / 1000;

        // Draw laser trajectory line to target
        ctx.strokeStyle = `rgba(239, 68, 68, ${Math.max(0.1, 0.6 - age * 0.15)})`;
        ctx.setLineDash([4, 4]);
        ctx.beginPath();
        ctx.moveTo(pt.x, pt.y);
        ctx.lineTo(targetX, targetY);
        ctx.stroke();
        ctx.setLineDash([]);

        // Shockwave ring
        const ringRadius = pt.radius + (age * 12) % pt.maxRadius;
        const ringAlpha = Math.max(0, 1 - (ringRadius / pt.maxRadius));

        ctx.strokeStyle = `rgba(239, 68, 68, ${ringAlpha})`;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, ringRadius, 0, Math.PI * 2);
        ctx.stroke();

        // Center dot
        ctx.fillStyle = "#ef4444";
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 4, 0, Math.PI * 2);
        ctx.fill();

        // Label
        ctx.fillStyle = "rgba(248, 250, 252, 0.85)";
        ctx.font = "10px JetBrains Mono";
        ctx.fillText(`${pt.ip} (${pt.country})`, pt.x + 8, pt.y - 4);

        // Keep active points for 25 seconds
        if (age > 25) {
            attackPoints.splice(i, 1);
        }
    }

    requestAnimationFrame(drawMap);
}

// ==============================================================================
// MODAL & MANUAL BLOCK
// ==============================================================================
const modal = document.getElementById("manual-modal");
document.getElementById("btn-manual-block-modal").onclick = () => modal.style.display = "flex";
document.getElementById("btn-close-modal").onclick = () => modal.style.display = "none";
document.getElementById("btn-cancel-modal").onclick = () => modal.style.display = "none";

document.getElementById("btn-confirm-block").onclick = async () => {
    const ip = document.getElementById("manual-ip-input").value.trim();
    const reason = document.getElementById("manual-reason-input").value.trim();
    const duration = Number.parseInt(document.getElementById("manual-duration-input").value, 10);

    if (!ip) {
        alert("Please enter a valid IP address");
        return;
    }
    const key = window.prompt("Module 4 admin API key");
    if (!key) return;

    try {
        const res = await fetch("/api/v1/blacklist", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-API-Key": key },
            body: JSON.stringify({ ip, reason, duration_seconds: Number.isNaN(duration) ? 3600 : duration })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        if (res.ok) {
            modal.style.display = "none";
            document.getElementById("manual-ip-input").value = "";
            fetchData();
        }
    } catch (e) {
        alert("Failed to block IP: " + e);
    }
};

function escapeHtml(str) {
    if (!str) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

// Init
window.onload = () => {
    initWebSocket();
    fetchData();
    drawMap();
    // Poll backup every 5s
    setInterval(fetchData, 5000);
};
