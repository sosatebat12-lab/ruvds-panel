// ─── Configuration ─────────────────────────────────────────────
const API_BASE = '';
let currentToken = localStorage.getItem('token');
let refreshInterval = null;
let currentFileDir = '/var/www';
let chartData = { cpu: [], ram: [], io: [], labels: [] };
const MAX_CHART_POINTS = 30;

// ─── Auth Check ────────────────────────────────────────────────
if (!currentToken) {
    window.location.href = '/';
}

// Verify token on load
fetch(`${API_BASE}/api/auth/me`, {
    headers: { 'Authorization': `Bearer ${currentToken}` }
}).then(r => {
    if (!r.ok) {
        localStorage.clear();
        window.location.href = '/';
        return;
    }
    return r.json();
}).then(user => {
    if (user) {
        document.getElementById('currentUsername').textContent = user.username;
        document.querySelector('.user-avatar').textContent = user.username[0].toUpperCase();
    }
});

// ─── Navigation ────────────────────────────────────────────────
document.querySelectorAll('.nav-item').forEach(item => {
    item.addEventListener('click', (e) => {
        e.preventDefault();
        const page = item.dataset.page;
        navigateTo(page);
    });
});

function navigateTo(page) {
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
    document.querySelector(`.nav-item[data-page="${page}"]`).classList.add('active');

    document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
    const target = document.getElementById(`page-${page}`);
    if (target) target.classList.add('active');

    const titles = {
        overview: 'Обзор',
        services: 'Сервисы',
        processes: 'Процессы',
        files: 'Файлы',
        firewall: 'Фаервол',
        logs: 'Логи',
        users: 'Пользователи',
        updates: 'Обновления',
        audit: 'Аудит',
        settings: 'Настройки'
    };
    document.querySelector('.page-title').textContent = titles[page] || page;

    // Load page data
    switch(page) {
        case 'overview': loadSystemStatus(); break;
        case 'services': loadServices(); break;
        case 'processes': loadProcesses(); break;
        case 'files': loadFiles(currentFileDir); break;
        case 'firewall': loadFirewall(); break;
        case 'logs': loadLogs(); break;
        case 'users': loadUsers(); break;
        case 'updates': break;
        case 'audit': loadAudit(); break;
    }
}

// ─── API Helper ────────────────────────────────────────────────
async function api(url, options = {}) {
    const headers = {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${currentToken}`,
        ...options.headers
    };
    const res = await fetch(`${API_BASE}${url}`, { ...options, headers });
    if (res.status === 401) {
        localStorage.clear();
        window.location.href = '/';
        return null;
    }
    const data = await res.json();
    if (!res.ok) {
        showToast(data.error || 'Error', 'error');
        return null;
    }
    return data;
}

// ─── Toast ─────────────────────────────────────────────────────
function showToast(message, type = 'info') {
    const container = document.getElementById('toastContainer');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 4000);
}

// ─── Modal ─────────────────────────────────────────────────────
function openModal(title, bodyHtml, footerHtml) {
    document.getElementById('modalTitle').textContent = title;
    document.getElementById('modalBody').innerHTML = bodyHtml;
    document.getElementById('modalFooter').innerHTML = footerHtml;
    document.getElementById('modalOverlay').style.display = 'flex';
}

function closeModal() {
    document.getElementById('modalOverlay').style.display = 'none';
}

// ─── System Status ─────────────────────────────────────────────
async function loadSystemStatus() {
    const data = await api('/api/system/status');
    if (!data) return;

    // CPU
    const cpuPercent = data.cpu.percent;
    document.getElementById('cpuValue').textContent = `${cpuPercent}%`;
    document.getElementById('cpuBar').style.width = `${cpuPercent}%`;
    document.getElementById('cpuDetail').textContent = `${data.cpu.cores} ядер • ${data.cpu.frequency}`;

    // Memory
    const memUsedGB = (data.memory.used / (1024**3)).toFixed(1);
    const memTotalGB = (data.memory.total / (1024**3)).toFixed(1);
    document.getElementById('memValue').textContent = `${memUsedGB} GB`;
    document.getElementById('memBar').style.width = `${data.memory.percent}%`;
    document.getElementById('memDetail').textContent = `${memUsedGB} / ${memTotalGB} GB`;

    // Disk
    const diskUsedGB = (data.disk.used / (1024**3)).toFixed(1);
    const diskTotalGB = (data.disk.total / (1024**3)).toFixed(1);
    document.getElementById('diskValue').textContent = `${diskUsedGB} GB`;
    document.getElementById('diskBar').style.width = `${data.disk.percent}%`;
    document.getElementById('diskDetail').textContent = `${diskUsedGB} / ${diskTotalGB} GB`;

    // Network
    const netSentMB = (data.network.bytes_sent / (1024**2)).toFixed(0);
    const netRecvMB = (data.network.bytes_recv / (1024**2)).toFixed(0);
    document.getElementById('netValue').textContent = `${netSentMB} MB sent`;
    document.getElementById('netDetail').textContent = `↑ ${netSentMB} MB ↓ ${netRecvMB} MB`;

    // Server Info
    document.getElementById('infoHostname').textContent = data.hostname;
    document.getElementById('infoOS').textContent = data.os;
    document.getElementById('infoKernel').textContent = data.kernel;
    document.getElementById('infoArch').textContent = data.architecture;
    document.getElementById('infoUptime').textContent = data.uptime_str;

    // Load average
    const load = await api('/api/system/load-average');
    if (load) {
        document.getElementById('infoLoad').textContent = `${load['1min'].toFixed(2)} / ${load['5min'].toFixed(2)} / ${load['15min'].toFixed(2)}`;
    }

    // IP
    const primaryIp = Object.values(data.network.interfaces)[0] || '—';
    document.getElementById('infoIP').textContent = primaryIp;

    // Chart
    updateChart(cpuPercent, data.memory.percent, data.disk.percent);
}

// ─── Chart (Simple Canvas) ─────────────────────────────────────
function updateChart(cpu, ram, disk) {
    const now = new Date().toLocaleTimeString('ru-RU');
    chartData.cpu.push(cpu);
    chartData.ram.push(ram);
    chartData.io.push(disk);
    chartData.labels.push(now);

    if (chartData.cpu.length > MAX_CHART_POINTS) {
        chartData.cpu.shift();
        chartData.ram.shift();
        chartData.io.shift();
        chartData.labels.shift();
    }

    const canvas = document.getElementById('resourceChart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const w = canvas.width = canvas.offsetWidth;
    const h = canvas.height = 120;

    ctx.clearRect(0, 0, w, h);

    // Grid
    ctx.strokeStyle = 'rgba(42, 58, 80, 0.5)';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
        const y = (h / 4) * i;
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(w, y);
        ctx.stroke();
    }

    drawLine(ctx, chartData.cpu, w, h, '#3b82f6');
    drawLine(ctx, chartData.ram, w, h, '#f59e0b');
    drawLine(ctx, chartData.io, w, h, '#06b6d4');
}

function drawLine(ctx, data, w, h, color) {
    if (data.length < 2) return;
    const step = w / (MAX_CHART_POINTS - 1);
    const startX = (MAX_CHART_POINTS - data.length) * step;

    ctx.beginPath();
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.lineJoin = 'round';

    data.forEach((val, i) => {
        const x = startX + i * step;
        const y = h - (val / 100) * h;
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
    });
    ctx.stroke();
}

// ─── Services ──────────────────────────────────────────────────
async function loadServices() {
    const services = await api('/api/services');
    if (!services) return;

    const tbody = document.getElementById('servicesBody');
    tbody.innerHTML = services.map(s => `
        <tr>
            <td><code>${s.name}</code></td>
            <td><span class="status-badge active">${s.active}</span></td>
            <td>${s.description}</td>
            <td>
                <div style="display:flex;gap:4px;flex-wrap:wrap">
                    <button class="btn-secondary" style="padding:4px 8px;font-size:11px" onclick="serviceAction('${s.name}','restart')">↻</button>
                    <button class="btn-secondary" style="padding:4px 8px;font-size:11px" onclick="serviceAction('${s.name}','stop')">■</button>
                    <button class="btn-secondary" style="padding:4px 8px;font-size:11px" onclick="serviceStatus('${s.name}')">ⓘ</button>
                </div>
            </td>
        </tr>
    `).join('');
}

async function serviceAction(name, action) {
    const result = await api(`/api/services/${name}/${action}`, { method: 'POST' });
    if (result) {
        showToast(`${name}: ${action} ${result.success ? 'OK' : 'Failed'}`, result.success ? 'success' : 'error');
        loadServices();
    }
}

async function serviceStatus(name) {
    const data = await api(`/api/services/${name}/status`);
    if (data) {
        openModal(`Статус: ${name}`,
            `<pre class="terminal-output" style="max-height:400px">${data.output}</pre>`,
            `<button class="btn-secondary" onclick="closeModal()">Закрыть</button>`
        );
    }
}

// ─── Processes ─────────────────────────────────────────────────
async function loadProcesses() {
    const processes = await api('/api/system/processes');
    if (!processes) return;

    const tbody = document.getElementById('processesBody');
    tbody.innerHTML = processes.map(p => `
        <tr>
            <td>${p.pid}</td>
            <td><code>${p.name}</code></td>
            <td>${p.username}</td>
            <td>${p.cpu_percent}%</td>
            <td>${p.memory_percent}%</td>
            <td>${p.status}</td>
            <td>
                <button class="btn-secondary" style="padding:4px 8px;font-size:11px;color:var(--danger);border-color:var(--danger)"
                    onclick="killProcess(${p.pid}, '${p.name}')">✕ Kill</button>
            </td>
        </tr>
    `).join('');
}

async function killProcess(pid, name) {
    openModal(`Убить процесс ${pid}?`,
        `<p>Вы уверены, что хотите убить процесс <code>${name}</code> (PID: ${pid})?</p>`,
        `
            <button class="btn-secondary" onclick="closeModal()">Отмена</button>
            <button class="btn-primary btn-danger" onclick="doKill(${pid})">Убить</button>
        `
    );
}

async function doKill(pid) {
    const result = await api(`/api/system/processes/${pid}`, { method: 'DELETE' });
    closeModal();
    if (result) {
        showToast('Процесс убит', 'success');
        loadProcesses();
    }
}

// ─── Files ─────────────────────────────────────────────────────
async function loadFiles(path) {
    currentFileDir = path;
    const files = await api(`/api/files?path=${encodeURIComponent(path)}`);
    if (!files) return;

    document.getElementById('fileBreadcrumb').textContent = path;

    const tbody = document.getElementById('filesBody');
    tbody.innerHTML = files.map(f => {
        const isDir = f.is_dir;
        const icon = isDir ? '📁' : getFileIcon(f.name);
        const size = isDir ? '—' : formatSize(f.size);
        return `
            <tr>
                <td>
                    <span style="cursor:pointer" onclick="${isDir ? `loadFiles('${f.path}')` : `editFile('${f.path}')`}">${icon} ${f.name}</span>
                </td>
                <td>${size}</td>
                <td>${formatDate(f.modified)}</td>
                <td><code>${f.permissions}</code></td>
                <td>
                    ${!isDir ? `<button class="btn-secondary" style="padding:4px 8px;font-size:11px" onclick="downloadFile('${f.path}')">↓</button>` : ''}
                    <button class="btn-secondary" style="padding:4px 8px;font-size:11px;color:var(--danger);border-color:var(--danger)" onclick="deleteFile('${f.path}')">✕</button>
                </td>
            </tr>
        `;
    }).join('');

    // Back button
    if (path !== '/') {
        const parentDir = path.split('/').slice(0, -1).join('/') || '/';
        tbody.insertAdjacentHTML('afterbegin', `
            <tr>
                <td colspan="5"><span style="cursor:pointer;color:var(--accent)" onclick="loadFiles('${parentDir}')">⬆ Наверх (${parentDir})</span></td>
            </tr>
        `);
    }
}

function getFileIcon(name) {
    const ext = name.split('.').pop().toLowerCase();
    const icons = {
        html: '🌐', css: '🎨', js: '📜', py: '🐍', sh: '⚙️',
        json: '📋', log: '📝', conf: '🔧', yml: '📄', yaml: '📄',
        sql: '🗃️', md: '📖', txt: '📝', php: '🔮', rb: '💎'
    };
    return icons[ext] || '📄';
}

function formatSize(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024**2) return `${(bytes/1024).toFixed(1)} KB`;
    if (bytes < 1024**3) return `${(bytes/1024**2).toFixed(1)} MB`;
    return `${(bytes/1024**3).toFixed(1)} GB`;
}

function formatDate(iso) {
    return new Date(iso).toLocaleString('ru-RU');
}

async function editFile(path) {
    const data = await api(`/api/files/content?path=${encodeURIComponent(path)}`);
    if (!data) return;

    openModal(`Редактирование: ${path.split('/').pop()}`,
        `<textarea id="fileEditor" style="width:100%;height:400px;background:#0d1117;color:#c9d1d9;border:1px solid var(--border);border-radius:8px;padding:12px;font-family:monospace;font-size:13px;resize:vertical">${escapeHtml(data.content)}</textarea>`,
        `
            <button class="btn-secondary" onclick="closeModal()">Отмена</button>
            <button class="btn-primary" onclick="saveFile('${path}')">Сохранить</button>
        `
    );
}

async function saveFile(path) {
    const content = document.getElementById('fileEditor').value;
    const result = await api('/api/files/content', {
        method: 'POST',
        body: JSON.stringify({ path, content })
    });
    if (result) {
        showToast('Файл сохранён', 'success');
        closeModal();
    }
}

function downloadFile(path) {
    window.open(`/api/files/download?path=${encodeURIComponent(path)}`);
}

async function deleteFile(path) {
    openModal('Удалить?',
        `<p>Вы уверены, что хотите удалить <code>${path}</code>?</p>`,
        `
            <button class="btn-secondary" onclick="closeModal()">Отмена</button>
            <button class="btn-primary btn-danger" onclick="doDeleteFile('${path}')">Удалить</button>
        `
    );
}

async function doDeleteFile(path) {
    const result = await api('/api/files/delete', {
        method: 'POST',
        body: JSON.stringify({ path })
    });
    closeModal();
    if (result) {
        showToast('Удалено', 'success');
        loadFiles(currentFileDir);
    }
}

async function createDirectory() {
    const name = prompt('Имя новой папки:');
    if (!name) return;
    const path = currentFileDir + '/' + name;
    const result = await api('/api/files/create-dir', {
        method: 'POST',
        body: JSON.stringify({ path })
    });
    if (result) {
        showToast('Папка создана', 'success');
        loadFiles(currentFileDir);
    }
}

function escapeHtml(text) {
    return text.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// ─── Firewall ──────────────────────────────────────────────────
async function loadFirewall() {
    const data = await api('/api/firewall/rules');
    if (data) {
        document.getElementById('firewallOutput').textContent = data.output;
    }
}

async function addFirewallRule() {
    const action = document.getElementById('fwAction').value;
    const port = document.getElementById('fwPort').value;
    const protocol = document.getElementById('fwProto').value;
    const from = document.getElementById('fwIP').value || 'any';

    if (!port) { showToast('Укажите порт', 'error'); return; }

    const result = await api('/api/firewall/rules', {
        method: 'POST',
        body: JSON.stringify({ action, port, protocol, from })
    });
    if (result) {
        showToast('Правило добавлено', 'success');
        loadFirewall();
    }
}

// ─── Logs ──────────────────────────────────────────────────────
async function loadLogs() {
    const logName = document.getElementById('logSelect').value;
    const lines = document.getElementById('logLines').value;
    const data = await api(`/api/logs/${logName}?lines=${lines}`);
    if (data) {
        document.getElementById('logOutput').textContent = data.output || 'Нет данных';
    }
}

// ─── Users ─────────────────────────────────────────────────────
async function loadUsers() {
    const users = await api('/api/users');
    if (!users) return;

    document.getElementById('usersBody').innerHTML = users.map(u => `
        <tr>
            <td>${u.id}</td>
            <td>${u.username}</td>
            <td>${u.role}</td>
            <td>${formatDate(u.created_at)}</td>
            <td>${u.last_login ? formatDate(u.last_login) : '—'}</td>
            <td><span class="status-badge ${u.is_active ? 'active' : 'inactive'}">${u.is_active ? 'Активен' : 'Отключён'}</span></td>
            <td>
                <button class="btn-secondary" style="padding:4px 8px;font-size:11px" onclick="toggleUser(${u.id})">${u.is_active ? 'Отключить' : 'Включить'}</button>
                ${u.id !== 1 ? `<button class="btn-secondary" style="padding:4px 8px;font-size:11px;color:var(--danger);border-color:var(--danger)" onclick="deleteUser(${u.id})">✕</button>` : ''}
            </td>
        </tr>
    `).join('');
}

function showCreateUserModal() {
    openModal('Создать пользователя', `
        <div class="form-group">
            <label>Имя пользователя</label>
            <input type="text" id="newUsername" class="input-field" style="width:100%;padding:10px">
        </div>
        <div class="form-group">
            <label>Пароль</label>
            <input type="password" id="newPassword" class="input-field" style="width:100%;padding:10px">
        </div>
        <div class="form-group">
            <label>Роль</label>
            <select id="newRole" class="input-select" style="width:100%;padding:10px">
                <option value="user">User</option>
                <option value="admin">Admin</option>
            </select>
        </div>
    `, `
        <button class="btn-secondary" onclick="closeModal()">Отмена</button>
        <button class="btn-primary" onclick="createUser()">Создать</button>
    `);
}

async function createUser() {
    const username = document.getElementById('newUsername').value;
    const password = document.getElementById('newPassword').value;
    const role = document.getElementById('newRole').value;

    if (!username || !password) { showToast('Заполните все поля', 'error'); return; }

    const result = await api('/api/users', {
        method: 'POST',
        body: JSON.stringify({ username, password, role })
    });
    closeModal();
    if (result) {
        showToast('Пользователь создан', 'success');
        loadUsers();
    }
}

async function toggleUser(id) {
    const result = await api(`/api/users/${id}/toggle`, { method: 'POST' });
    if (result) {
        showToast('Пользователь обновлён', 'success');
        loadUsers();
    }
}

async function deleteUser(id) {
    openModal('Удалить пользователя?',
        '<p>Это действие нельзя отменить.</p>',
        `
            <button class="btn-secondary" onclick="closeModal()">Отмена</button>
            <button class="btn-primary btn-danger" onclick="doDeleteUser(${id})">Удалить</button>
        `
    );
}

async function doDeleteUser(id) {
    const result = await api(`/api/users/${id}`, { method: 'DELETE' });
    closeModal();
    if (result) {
        showToast('Пользователь удалён', 'success');
        loadUsers();
    }
}

// ─── Updates ───────────────────────────────────────────────────
async function checkForUpdates() {
    const updates = await api('/api/system/updates');
    if (!updates) return;

    const list = document.getElementById('updatesList');
    const btn = document.getElementById('installUpdatesBtn');

    if (updates.length === 0) {
        list.innerHTML = '<p style="color:var(--success)">✓ Все пакеты обновлены</p>';
        btn.style.display = 'none';
    } else {
        list.innerHTML = `<p>Доступно обновлений: <strong>${updates.length}</strong></p>
            <ul style="margin-top:12px;max-height:300px;overflow:auto">
                ${updates.map(u => `<li style="padding:4px 0;font-size:13px"><code>${u.name}</code> ${u.current} → ${u.available}</li>`).join('')}
            </ul>`;
        btn.style.display = 'inline-flex';
    }
}

async function installUpdatesFromPage() {
    const output = document.getElementById('updateOutput');
    output.style.display = 'block';
    output.textContent = 'Установка обновлений... Это может занять несколько минут.\n';

    const result = await api('/api/system/updates', { method: 'POST' });
    if (result) {
        output.textContent += '\n' + result.output;
        showToast('Обновления установлены', 'success');
    }
}

// ─── Audit ─────────────────────────────────────────────────────
async function loadAudit() {
    const logs = await api('/api/audit?limit=100');
    if (!logs) return;

    document.getElementById('auditBody').innerHTML = logs.map(l => `
        <tr>
            <td>${formatDate(l.timestamp)}</td>
            <td>${l.username || '—'}</td>
            <td><code>${l.action}</code></td>
            <td>${l.details || '—'}</td>
            <td><code>${l.ip_address || '—'}</code></td>
        </tr>
    `).join('');
}

// ─── System Actions ────────────────────────────────────────────
function confirmAction(action) {
    const label = action === 'reboot' ? 'перезагрузить' : 'выключить';
    openModal(`Подтверждение: ${label === 'перезагрузить' ? 'Перезагрузка' : 'Выключение'}`,
        `<p>Вы уверены, что хотите ${label} сервер?</p>`,
        `
            <button class="btn-secondary" onclick="closeModal()">Отмена</button>
            <button class="btn-primary btn-danger" onclick="doAction('${action}')">${label === 'перезагрузить' ? 'Перезагрузить' : 'Выключить'}</button>
        `
    );
}

async function doAction(action) {
    const result = await api(`/api/system/${action}`, { method: 'POST' });
    closeModal();
    if (result) {
        showToast(result.message, 'success');
    }
}

// ─── Password Change ──────────────────────────────────────────
async function changePassword() {
    const current = document.getElementById('currentPass').value;
    const newPass = document.getElementById('newPass').value;
    const confirm = document.getElementById('confirmPass').value;

    if (newPass !== confirm) { showToast('Пароли не совпадают', 'error'); return; }
    if (newPass.length < 8) { showToast('Минимум 8 символов', 'error'); return; }

    const result = await api('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ current_password: current, new_password: newPass })
    });
    if (result) {
        showToast('Пароль изменён', 'success');
        document.getElementById('currentPass').value = '';
        document.getElementById('newPass').value = '';
        document.getElementById('confirmPass').value = '';
    }
}

// ─── Logout ────────────────────────────────────────────────────
async function logout() {
    await api('/api/auth/logout', { method: 'POST' });
    localStorage.clear();
    window.location.href = '/';
}

// ─── Sidebar Toggle (Mobile) ──────────────────────────────────
function toggleSidebar() {
    document.getElementById('sidebar').classList.toggle('open');
}

// ─── Search Filters ────────────────────────────────────────────
document.getElementById('serviceSearch')?.addEventListener('input', (e) => {
    const q = e.target.value.toLowerCase();
    document.querySelectorAll('#servicesBody tr').forEach(tr => {
        tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
    });
});

document.getElementById('processSearch')?.addEventListener('input', (e) => {
    const q = e.target.value.toLowerCase();
    document.querySelectorAll('#processesBody tr').forEach(tr => {
        tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
    });
});

// ─── Init ──────────────────────────────────────────────────────
loadSystemStatus();
refreshInterval = setInterval(loadSystemStatus, 10000);