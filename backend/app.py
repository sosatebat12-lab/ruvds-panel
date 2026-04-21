#!/usr/bin/env python3
"""
Server Panel API — Flask backend
Ubuntu 24.04 compatible
"""

import os
import sys
import json
import time
import socket
import hashlib
import secrets
import subprocess
import shutil
import psutil
import platform
import re
import logging
from datetime import datetime, timedelta
from functools import wraps
from typing import Optional
from flask import Flask, request, jsonify, send_file
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import threading

# ─── Configuration ───────────────────────────────────────────────
app = Flask(__name__, static_folder='../frontend', static_url_path='')

import os
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, '..', 'data', 'panel.db')
SECRET_KEY = secrets.token_hex(32)
TOKEN_EXPIRY = 86400  # 24 hours
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION = 900  # 15 minutes

# Security headers
@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';"
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate'
    return response

# ─── Database ────────────────────────────────────────────────────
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
            role TEXT DEFAULT 'admin',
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
    # Create default admin if not exists
    cursor = conn.execute('SELECT id FROM users WHERE username = ?', ('admin',))
    if not cursor.fetchone():
        default_pass = generate_password_hash('RuvdsAdmin2026!')
        conn.execute(
            'INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)',
            ('admin', default_pass, 'admin')
        )
        conn.commit()
    conn.close()

# ─── Authentication ──────────────────────────────────────────────
def check_rate_limit(username, ip):
    conn = get_db()
    cutoff = datetime.now() - timedelta(seconds=LOCKOUT_DURATION)
    cursor = conn.execute('''
        SELECT COUNT(*) as cnt FROM login_attempts
        WHERE username = ? AND ip_address = ? AND timestamp > ? AND success = 0
    ''', (username, ip, cutoff))
    count = cursor.fetchone()['cnt']
    conn.close()
    return count >= MAX_FAILED_ATTEMPTS

def log_login_attempt(username, ip, success):
    conn = get_db()
    conn.execute(
        'INSERT INTO login_attempts (username, ip_address, success) VALUES (?, ?, ?)',
        (username, ip, success)
    )
    conn.commit()
    conn.close()

def log_audit(user_id, action, details, ip):
    conn = get_db()
    conn.execute(
        'INSERT INTO audit_log (user_id, action, details, ip_address) VALUES (?, ?, ?, ?)',
        (user_id, action, details, ip)
    )
    conn.commit()
    conn.close()

def authenticate(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization', '').replace('Bearer ', '')
        if not token:
            return jsonify({'error': 'Authentication required'}), 401
        conn = get_db()
        cursor = conn.execute('''
            SELECT s.user_id, s.expires_at, u.role, u.is_active
            FROM sessions s
            JOIN users u ON s.user_id = u.id
            WHERE s.token = ?
        ''', (token,))
        session = cursor.fetchone()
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

# ─── Auth Routes ─────────────────────────────────────────────────
@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username', '')
    password = data.get('password', '')
    ip = request.remote_addr

    if check_rate_limit(username, ip):
        return jsonify({'error': 'Too many failed attempts. Try again later.'}), 429

    conn = get_db()
    cursor = conn.execute('SELECT id, password_hash FROM users WHERE username = ? AND is_active = 1', (username,))
    user = cursor.fetchone()

    if user and check_password_hash(user['password_hash'], password):
        token = secrets.token_hex(32)
        expires = datetime.now() + timedelta(seconds=TOKEN_EXPIRY)
        conn.execute('''
            INSERT INTO sessions (token, user_id, expires_at, ip_address, user_agent)
            VALUES (?, ?, ?, ?, ?)
        ''', (token, user['id'], expires.isoformat(), ip, request.user_agent.string))
        conn.execute('UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?', (user['id'],))
        conn.commit()
        conn.close()
        log_login_attempt(username, ip, True)
        log_audit(user['id'], 'login', 'User logged in', ip)
        return jsonify({
            'token': token,
            'expires_at': expires.isoformat(),
            'username': username
        })
    else:
        conn.close()
        log_login_attempt(username, ip, False)
        return jsonify({'error': 'Invalid credentials'}), 401

@app.route('/api/auth/logout', methods=['POST'])
@authenticate
def logout():
    token = request.headers.get('Authorization', '').replace('Bearer ', '')
    conn = get_db()
    conn.execute('DELETE FROM sessions WHERE token = ?', (token,))
    conn.commit()
    conn.close()
    log_audit(request.user_id, 'logout', 'User logged out', request.remote_addr)
    return jsonify({'message': 'Logged out'})

@app.route('/api/auth/me', methods=['GET'])
@authenticate
def get_me():
    conn = get_db()
    cursor = conn.execute('SELECT id, username, role, created_at, last_login FROM users WHERE id = ?', (request.user_id,))
    user = cursor.fetchone()
    conn.close()
    if user:
        return jsonify(dict(user))
    return jsonify({'error': 'User not found'}), 404

@app.route('/api/auth/change-password', methods=['POST'])
@authenticate
def change_password():
    data = request.get_json()
    current = data.get('current_password', '')
    new_pass = data.get('new_password', '')
    if len(new_pass) < 8:
        return jsonify({'error': 'Password must be at least 8 characters'}), 400

    conn = get_db()
    cursor = conn.execute('SELECT password_hash FROM users WHERE id = ?', (request.user_id,))
    user = cursor.fetchone()
    if user and check_password_hash(user['password_hash'], current):
        conn.execute('UPDATE users SET password_hash = ? WHERE id = ?',
                     (generate_password_hash(new_pass), request.user_id))
        conn.execute('DELETE FROM sessions WHERE user_id = ? AND token != ?',
                     (request.user_id, request.headers.get('Authorization', '').replace('Bearer ', '')))
        conn.commit()
        conn.close()
        log_audit(request.user_id, 'password_change', 'Password changed', request.remote_addr)
        return jsonify({'message': 'Password changed'})
    conn.close()
    return jsonify({'error': 'Invalid current password'}), 401

# ─── System Monitoring ───────────────────────────────────────────
@app.route('/api/system/status', methods=['GET'])
@authenticate
def system_status():
    uptime_seconds = time.time() - psutil.boot_time()
    cpu_percent = psutil.cpu_percent(interval=1)
    cpu_freq = psutil.cpu_freq()
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage('/')
    swap = psutil.swap_memory()

    return jsonify({
        'hostname': socket.gethostname(),
        'os': f'{platform.system()} {platform.release()}',
        'kernel': platform.release(),
        'architecture': platform.machine(),
        'uptime': uptime_seconds,
        'uptime_str': format_uptime(uptime_seconds),
        'cpu': {
            'percent': cpu_percent,
            'cores': psutil.cpu_count(logical=True),
            'physical_cores': psutil.cpu_count(logical=False),
            'frequency': f'{cpu_freq.current:.0f} MHz' if cpu_freq else 'N/A'
        },
        'memory': {
            'total': mem.total,
            'used': mem.used,
            'available': mem.available,
            'percent': mem.percent
        },
        'swap': {
            'total': swap.total,
            'used': swap.used,
            'percent': swap.percent
        },
        'disk': {
            'total': disk.total,
            'used': disk.used,
            'free': disk.free,
            'percent': disk.percent
        },
        'network': get_network_info(),
        'boot_time': datetime.fromtimestamp(psutil.boot_time()).isoformat()
    })

def format_uptime(seconds):
    days = int(seconds // 86400)
    hours = int((seconds % 86400) // 3600)
    minutes = int((seconds % 3600) // 60)
    return f"{days}d {hours}h {minutes}m"

def get_network_info():
    net_io = psutil.net_io_counters()
    addrs = psutil.net_if_addrs()
    interfaces = {}
    for iface, addrs_list in addrs.items():
        for addr in addrs_list:
            if addr.family == socket.AF_INET:
                interfaces[iface] = addr.address
    return {
        'bytes_sent': net_io.bytes_sent,
        'bytes_recv': net_io.bytes_recv,
        'packets_sent': net_io.packets_sent,
        'packets_recv': net_io.packets_recv,
        'interfaces': interfaces
    }

@app.route('/api/system/load-average', methods=['GET'])
@authenticate
def load_average():
    load = os.getloadavg()
    return jsonify({
        '1min': load[0],
        '5min': load[1],
        '15min': load[2]
    })

@app.route('/api/system/processes', methods=['GET'])
@authenticate
def get_processes():
    processes = []
    for proc in psutil.process_iter(['pid', 'name', 'username', 'status', 'memory_percent', 'cpu_percent', 'create_time']):
        try:
            info = proc.info
            processes.append({
                'pid': info['pid'],
                'name': info['name'] or 'unknown',
                'username': info['username'] or 'root',
                'status': info['status'],
                'memory_percent': round(info['memory_percent'] or 0, 2),
                'cpu_percent': round(info['cpu_percent'] or 0, 2),
                'create_time': datetime.fromtimestamp(info['create_time']).isoformat()
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    processes.sort(key=lambda x: x['memory_percent'], reverse=True)
    return jsonify(processes[:100])

@app.route('/api/system/processes/<int:pid>', methods=['DELETE'])
@authenticate
def kill_process(pid):
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    try:
        proc = psutil.Process(pid)
        proc_name = proc.name()
        proc.kill()
        log_audit(request.user_id, 'kill_process', f'Killed process {pid} ({proc_name})', request.remote_addr)
        return jsonify({'message': f'Process {pid} killed'})
    except psutil.NoSuchProcess:
        return jsonify({'error': 'Process not found'}), 404
    except psutil.AccessDenied:
        return jsonify({'error': 'Access denied'}), 403

# ─── Services Management ────────────────────────────────────────
@app.route('/api/services', methods=['GET'])
@authenticate
def list_services():
    try:
        result = subprocess.run(
            ['systemctl', 'list-units', '--type=service', '--state=active', '--no-pager', '--no-legend'],
            capture_output=True, text=True, timeout=10
        )
        services = []
        for line in result.stdout.strip().split('\n'):
            parts = line.split()
            if len(parts) >= 4:
                services.append({
                    'name': parts[0],
                    'load': parts[1],
                    'active': parts[2],
                    'sub': parts[3],
                    'description': ' '.join(parts[4:])
                })
        return jsonify(services)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/services/<service_name>/status', methods=['GET'])
@authenticate
def service_status(service_name):
    if not re.match(r'^[a-zA-Z0-9_-]+\.?service$', service_name):
        return jsonify({'error': 'Invalid service name'}), 400
    try:
        result = subprocess.run(
            ['systemctl', 'status', service_name, '--no-pager'],
            capture_output=True, text=True, timeout=10
        )
        result2 = subprocess.run(
            ['systemctl', 'is-active', service_name],
            capture_output=True, text=True, timeout=5
        )
        return jsonify({
            'status': result2.stdout.strip(),
            'output': result.stdout
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/services/<service_name>/<action>', methods=['POST'])
@authenticate
def service_action(service_name, action):
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    if not re.match(r'^[a-zA-Z0-9_-]+\.?service$', service_name):
        return jsonify({'error': 'Invalid service name'}), 400
    if action not in ('start', 'stop', 'restart', 'reload', 'enable', 'disable'):
        return jsonify({'error': 'Invalid action'}), 400
    try:
        result = subprocess.run(
            ['systemctl', action, service_name],
            capture_output=True, text=True, timeout=30
        )
        log_audit(request.user_id, 'service_action', f'{action} {service_name}', request.remote_addr)
        return jsonify({
            'success': result.returncode == 0,
            'output': result.stdout + result.stderr
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─── Firewall Management ────────────────────────────────────────
@app.route('/api/firewall/rules', methods=['GET'])
@authenticate
def firewall_rules():
    try:
        result = subprocess.run(['ufw', 'status', 'numbered', '--verbose'], capture_output=True, text=True, timeout=10)
        return jsonify({'output': result.stdout, 'raw': result.stderr})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/firewall/rules', methods=['POST'])
@authenticate
def add_firewall_rule():
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    data = request.get_json()
    action = data.get('action', 'allow')  # allow, deny, reject
    port = data.get('port')
    protocol = data.get('protocol', 'tcp')
    from_ip = data.get('from', 'any')
    try:
        cmd = ['ufw', action]
        if protocol != 'any':
            cmd.extend(['-p', protocol])
        cmd.append(str(port))
        if from_ip != 'any':
            cmd.extend(['from', from_ip])
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        log_audit(request.user_id, 'firewall_add', f'{action} port {port}/{protocol}', request.remote_addr)
        return jsonify({'success': result.returncode == 0, 'output': result.stdout})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/firewall/rules/<int:rule_num>', methods=['DELETE'])
@authenticate
def delete_firewall_rule(rule_num):
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    try:
        result = subprocess.run(['ufw', 'delete', str(rule_num)], capture_output=True, text=True, timeout=10)
        log_audit(request.user_id, 'firewall_delete', f'Deleted rule {rule_num}', request.remote_addr)
        return jsonify({'success': result.returncode == 0, 'output': result.stdout})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─── File Manager ───────────────────────────────────────────────
@app.route('/api/files', methods=['GET'])
@authenticate
def list_files():
    path = request.args.get('path', '/')
    if not path.startswith('/var/www/') and not path.startswith('/home/') and not path.startswith('/tmp/') and not path.startswith('/etc/nginx/') and not path.startswith('/var/log/'):
        return jsonify({'error': 'Access denied to this path'}), 403
    try:
        entries = []
        for entry in os.scandir(path):
            stat = entry.stat()
            entries.append({
                'name': entry.name,
                'path': entry.path,
                'is_dir': entry.is_dir(),
                'size': stat.st_size,
                'modified': datetime.fromtimestamp(stat.st_mtime).isoformat(),
                'permissions': oct(stat.st_mode)[-3:]
            })
        entries.sort(key=lambda x: (not x['is_dir'], x['name'].lower()))
        return jsonify(entries)
    except PermissionError:
        return jsonify({'error': 'Permission denied'}), 403
    except FileNotFoundError:
        return jsonify({'error': 'Path not found'}), 404

@app.route('/api/files/content', methods=['GET'])
@authenticate
def read_file():
    path = request.args.get('path', '')
    if not os.path.isfile(path):
        return jsonify({'error': 'File not found'}), 404
    if os.path.getsize(path) > 1024 * 1024:  # 1MB limit
        return jsonify({'error': 'File too large'}), 400
    try:
        with open(path, 'r', errors='replace') as f:
            content = f.read()
        return jsonify({'content': content})
    except PermissionError:
        return jsonify({'error': 'Permission denied'}), 403

@app.route('/api/files/content', methods=['POST'])
@authenticate
def write_file():
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    data = request.get_json()
    path = data.get('path', '')
    content = data.get('content', '')
    try:
        with open(path, 'w') as f:
            f.write(content)
        log_audit(request.user_id, 'file_write', f'Edited file: {path}', request.remote_addr)
        return jsonify({'message': 'File saved'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/files/download', methods=['GET'])
@authenticate
def download_file():
    path = request.args.get('path', '')
    if not os.path.isfile(path):
        return jsonify({'error': 'File not found'}), 404
    return send_file(path, as_attachment=True)

@app.route('/api/files/create-dir', methods=['POST'])
@authenticate
def create_dir():
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    data = request.get_json()
    path = data.get('path', '')
    try:
        os.makedirs(path, exist_ok=True)
        log_audit(request.user_id, 'mkdir', f'Created directory: {path}', request.remote_addr)
        return jsonify({'message': 'Directory created'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/files/delete', methods=['POST'])
@authenticate
def delete_file():
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    data = request.get_json()
    path = data.get('path', '')
    try:
        if os.path.isdir(path):
            shutil.rmtree(path)
        else:
            os.remove(path)
        log_audit(request.user_id, 'file_delete', f'Deleted: {path}', request.remote_addr)
        return jsonify({'message': 'Deleted'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─── Users Management ───────────────────────────────────────────
@app.route('/api/users', methods=['GET'])
@authenticate
def list_users():
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    conn = get_db()
    cursor = conn.execute('SELECT id, username, role, created_at, last_login, is_active FROM users')
    users = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify(users)

@app.route('/api/users', methods=['POST'])
@authenticate
def create_user():
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    data = request.get_json()
    username = data.get('username', '')
    password = data.get('password', '')
    role = data.get('role', 'user')
    if len(password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters'}), 400
    try:
        conn = get_db()
        conn.execute(
            'INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)',
            (username, generate_password_hash(password), role)
        )
        conn.commit()
        conn.close()
        log_audit(request.user_id, 'create_user', f'Created user: {username}', request.remote_addr)
        return jsonify({'message': 'User created'})
    except sqlite3.IntegrityError:
        return jsonify({'error': 'Username already exists'}), 409

@app.route('/api/users/<int:user_id>/toggle', methods=['POST'])
@authenticate
def toggle_user(user_id):
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    if user_id == request.user_id:
        return jsonify({'error': 'Cannot disable yourself'}), 400
    conn = get_db()
    conn.execute('UPDATE users SET is_active = NOT is_active WHERE id = ?', (user_id,))
    conn.commit()
    conn.execute('DELETE FROM sessions WHERE user_id = ?', (user_id,))
    conn.commit()
    conn.close()
    log_audit(request.user_id, 'toggle_user', f'Toggled user {user_id}', request.remote_addr)
    return jsonify({'message': 'User toggled'})

@app.route('/api/users/<int:user_id>', methods=['DELETE'])
@authenticate
def delete_user(user_id):
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    if user_id == request.user_id:
        return jsonify({'error': 'Cannot delete yourself'}), 400
    conn = get_db()
    conn.execute('DELETE FROM users WHERE id = ?', (user_id,))
    conn.execute('DELETE FROM sessions WHERE user_id = ?', (user_id,))
    conn.commit()
    conn.close()
    log_audit(request.user_id, 'delete_user', f'Deleted user {user_id}', request.remote_addr)
    return jsonify({'message': 'User deleted'})

# ─── Audit Log ──────────────────────────────────────────────────
@app.route('/api/audit', methods=['GET'])
@authenticate
def get_audit_log():
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    limit = request.args.get('limit', 100, type=int)
    conn = get_db()
    cursor = conn.execute('''
        SELECT a.*, u.username
        FROM audit_log a
        LEFT JOIN users u ON a.user_id = u.id
        ORDER BY a.timestamp DESC
        LIMIT ?
    ''', (limit,))
    logs = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify(logs)

# ─── System Actions ─────────────────────────────────────────────
@app.route('/api/system/reboot', methods=['POST'])
@authenticate
def reboot_system():
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    log_audit(request.user_id, 'reboot', 'System reboot initiated', request.remote_addr)
    subprocess.Popen(['shutdown', '-r', '+1', 'Server reboot initiated via panel'])
    return jsonify({'message': 'Reboot scheduled in 1 minute'})

@app.route('/api/system/shutdown', methods=['POST'])
@authenticate
def shutdown_system():
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    log_audit(request.user_id, 'shutdown', 'System shutdown initiated', request.remote_addr)
    subprocess.Popen(['shutdown', '+1', 'Server shutdown initiated via panel'])
    return jsonify({'message': 'Shutdown scheduled in 1 minute'})

@app.route('/api/system/updates', methods=['GET'])
@authenticate
def check_updates():
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    try:
        result = subprocess.run(
            ['apt', 'list', '--upgradable'],
            capture_output=True, text=True, timeout=60
        )
        lines = result.stdout.strip().split('\n')[1:]  # skip header
        updates = []
        for line in lines:
            parts = line.split()
            if len(parts) >= 3:
                updates.append({
                    'name': parts[0].split('/')[0],
                    'current': parts[1],
                    'available': parts[2]
                })
        return jsonify(updates)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/system/updates', methods=['POST'])
@authenticate
def install_updates():
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    try:
        result = subprocess.run(
            ['bash', '-c', 'DEBIAN_FRONTEND=noninteractive apt update && DEBIAN_FRONTEND=noninteractive apt upgrade -y'],
            capture_output=True, text=True, timeout=600
        )
        log_audit(request.user_id, 'system_update', 'System updates installed', request.remote_addr)
        return jsonify({
            'success': result.returncode == 0,
            'output': result.stdout[-5000:] + result.stderr[-5000:]  # last 5000 chars
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─── Cron Jobs ───────────────────────────────────────────────────
@app.route('/api/cron', methods=['GET'])
@authenticate
def list_cron():
    if request.user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    try:
        result = subprocess.run(['crontab', '-l'], capture_output=True, text=True, timeout=10)
        return jsonify({'output': result.stdout if result.returncode == 0 else 'No crontab'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─── Logs ────────────────────────────────────────────────────────
@app.route('/api/logs/<log_name>', methods=['GET'])
@authenticate
def read_log(log_name):
    allowed_logs = ['syslog', 'auth.log', 'kern.log', 'fail2ban', 'nginx', 'mysql', 'postgresql']
    log_map = {
        'syslog': '/var/log/syslog',
        'auth.log': '/var/log/auth.log',
        'kern.log': '/var/log/kern.log',
        'nginx': '/var/log/nginx/access.log',
        'mysql': '/var/log/mysql/error.log',
        'postgresql': '/var/log/postgresql/',
    }
    if log_name not in log_map:
        return jsonify({'error': 'Log not found'}), 404

    path = log_map[log_name]
    lines = request.args.get('lines', 200, type=int)
    try:
        result = subprocess.run(['tail', '-n', str(lines), path], capture_output=True, text=True, timeout=10)
        return jsonify({'output': result.stdout})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─── Static Files ───────────────────────────────────────────────
@app.route('/')
def index():
    return send_file('../frontend/index.html')

@app.route('/dashboard')
def dashboard():
    return send_file('../frontend/dashboard.html')

# ─── Start ──────────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=8443, ssl_context=('cert.pem', 'key.pem'))