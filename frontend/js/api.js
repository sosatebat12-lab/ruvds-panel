/**
 * Универсальный API-клиент с автоматической подстановкой токена
 * и обработкой ошибок авторизации
 */
class ApiClient {
    constructor(base = '') {
        this.base = base;
        this.token = localStorage.getItem('token');
    }

    setToken(token) {
        this.token = token;
        localStorage.setItem('token', token);
    }

    clearToken() {
        this.token = null;
        localStorage.removeItem('token');
    }

    async _request(url, options = {}) {
        const headers = { 'Content-Type': 'application/json', ...options.headers };
        if (this.token) headers['Authorization'] = `Bearer ${this.token}`;

        const res = await fetch(`${this.base}${url}`, { ...options, headers });
        if (res.status === 401) {
            this.clearToken();
            window.location.href = '/';
            throw new Error('Unauthorized');
        }

        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Request failed');
        return data;
    }

    // Auth
    login(data) { return this._request('/api/auth/login', { method: 'POST', body: JSON.stringify(data) }); }
    logout() { return this._request('/api/auth/logout', { method: 'POST' }); }
    getMe() { return this._request('/api/auth/me'); }
    changePassword(data) { return this._request('/api/auth/change-password', { method: 'POST', body: JSON.stringify(data) }); }

    // System
    getSystemStatus() { return this._request('/api/system/status'); }
    getLoadAverage() { return this._request('/api/system/load-average'); }
    getProcesses() { return this._request('/api/system/processes'); }
    killProcess(pid) { return this._request(`/api/system/processes/${pid}`, { method: 'DELETE' }); }

    // Services
    getServices() { return this._request('/api/services'); }
    getServiceStatus(name) { return this._request(`/api/services/${name}/status`); }
    controlService(name, action) { return this._request(`/api/services/${name}/${action}`, { method: 'POST' }); }

    // Files
    getFiles(path) { return this._request(`/api/files?path=${encodeURIComponent(path)}`); }
    readFile(path) { return this._request(`/api/files/content?path=${encodeURIComponent(path)}`); }
    saveFile(path, content) { return this._request('/api/files/content', { method: 'POST', body: JSON.stringify({ path, content }) }); }
    createDir(path) { return this._request('/api/files/create-dir', { method: 'POST', body: JSON.stringify({ path }) }); }
    deleteFile(path) { return this._request('/api/files/delete', { method: 'POST', body: JSON.stringify({ path }) }); }
    downloadFile(path) { window.open(`/api/files/download?path=${encodeURIComponent(path)}`); }

    // Firewall
    getFirewallRules() { return this._request('/api/firewall/rules'); }
    addFirewallRule(data) { return this._request('/api/firewall/rules', { method: 'POST', body: JSON.stringify(data) }); }
    deleteFirewallRule(num) { return this._request(`/api/firewall/rules/${num}`, { method: 'DELETE' }); }

    // Logs & Updates & Audit & Users
    getLogs(name, lines) { return this._request(`/api/logs/${name}?lines=${lines}`); }
    checkUpdates() { return this._request('/api/system/updates'); }
    installUpdates() { return this._request('/api/system/updates', { method: 'POST' }); }
    getAudit(limit = 100) { return this._request(`/api/audit?limit=${limit}`); }
    getUsers() { return this._request('/api/users'); }
    createUser(data) { return this._request('/api/users', { method: 'POST', body: JSON.stringify(data) }); }
    toggleUser(id) { return this._request(`/api/users/${id}/toggle`, { method: 'POST' }); }
    deleteUser(id) { return this._request(`/api/users/${id}`, { method: 'DELETE' }); }
}

// Глобальный экземпляр
const api = new ApiClient();