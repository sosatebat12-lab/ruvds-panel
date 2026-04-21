/**
 * Логика авторизации: форма входа, проверка сессии, выход
 */
document.addEventListener('DOMContentLoaded', () => {
    const loginForm = document.getElementById('loginForm');
    if (loginForm) initLoginPage();
    else checkSession();
});

function initLoginPage() {
    const form = document.getElementById('loginForm');
    const errorEl = document.getElementById('loginError');
    const btn = document.getElementById('loginBtn');
    const btnText = btn.querySelector('.btn-text');
    const btnLoader = btn.querySelector('.btn-loader');

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        errorEl.style.display = 'none';
        btn.disabled = true;
        btnText.style.display = 'none';
        btnLoader.style.display = 'inline-flex';

        try {
            const res = await api.login({
                username: document.getElementById('username').value,
                password: document.getElementById('password').value
            });
            api.setToken(res.token);
            window.location.href = '/dashboard';
        } catch (err) {
            errorEl.textContent = err.message || 'Ошибка входа';
            errorEl.style.display = 'block';
        } finally {
            btn.disabled = false;
            btnText.style.display = 'inline';
            btnLoader.style.display = 'none';
        }
    });
}

async function checkSession() {
    if (!api.token) {
        window.location.href = '/';
        return;
    }
    try {
        const user = await api.getMe();
        if (user) {
            document.getElementById('currentUsername').textContent = user.username;
            document.querySelector('.user-avatar').textContent = user.username[0].toUpperCase();
        }
    } catch {
        api.clearToken();
        window.location.href = '/';
    }
}

function togglePasswordVisibility() {
    const input = document.getElementById('password');
    input.type = input.type === 'password' ? 'text' : 'password';
}

async function logout() {
    try { await api.logout(); } catch {}
    api.clearToken();
    window.location.href = '/';
}