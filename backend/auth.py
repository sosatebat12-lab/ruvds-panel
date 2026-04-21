"""
Модуль аутентификации: БД, сессии, rate-limiting, JWT-токены, декоратор защиты
"""
import os
import sqlite3
import secrets
from datetime import datetime, timedelta
from functools import wraps
from flask import request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

DB_PATH = '/var/www/server-panel/data/panel.db'
TOKEN_EXPIRY = 86400  # 24 часа
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION = 900  # 15 минут

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_db()
    conn.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            is_active INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT UNIQUE NOT NULL,
            user_id INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL,
            ip_address TEXT,
            user_agent TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            success INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            details TEXT,
            ip_address TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
    ''')
    cursor = conn.execute('SELECT id FROM users WHERE username = ?', ('admin',))
    if not cursor.fetchone():
        default_hash = generate_password_hash('RuvdsAdmin2026!')
        conn.execute('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)',
                     ('admin', default_hash, 'admin'))
    conn.commit()
    conn.close()

def check_rate_limit(username, ip):
    conn = get_db()
    cutoff = datetime.now() - timedelta(seconds=LOCKOUT_DURATION)
    count = conn.execute('''
        SELECT COUNT(*) FROM login_attempts
        WHERE username = ? AND ip_address = ? AND timestamp > ? AND success = 0
    ''', (username, ip, cutoff)).fetchone()[0]
    conn.close()
    return count >= MAX_FAILED_ATTEMPTS

def log_login_attempt(username, ip, success):
    conn = get_db()
    conn.execute('INSERT INTO login_attempts (username, ip_address, success) VALUES (?, ?, ?)',
                 (username, ip, success))
    conn.commit()
    conn.close()

def log_audit(user_id, action, details, ip):
    conn = get_db()
    conn.execute('INSERT INTO audit_log (user_id, action, details, ip_address) VALUES (?, ?, ?, ?)',
                 (user_id, action, details, ip))
    conn.commit()
    conn.close()

def require_auth(f):
    """Декоратор для защиты маршрутов"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization', '').replace('Bearer ', '')
        if not token:
            return jsonify({'error': 'Authentication required'}), 401

        conn = get_db()
        session = conn.execute('''
            SELECT s.user_id, s.expires_at, u.role, u.is_active
            FROM sessions s JOIN users u ON s.user_id = u.id WHERE s.token = ?
        ''', (token,)).fetchone()
        conn.close()

        if not session:
            return jsonify({'error': 'Invalid token'}), 401
        if datetime.now() > datetime.fromisoformat(session['expires_at']):
            return jsonify({'error': 'Token expired'}), 401
        if not session['is_active']:
            return jsonify({'error': 'Account disabled'}), 403

        request.user_id = session['user_id']
        request.user_role = session['role']
        return f(*args, **kwargs)
    return decorated