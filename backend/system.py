"""
Системные утилиты: мониторинг, сервисы, процессы, фаервол, логи, обновления
"""
import os
import time
import socket
import subprocess
import psutil
import platform
import re
from datetime import datetime

def get_system_status():
    uptime_seconds = time.time() - psutil.boot_time()
    days = int(uptime_seconds // 86400)
    hours = int((uptime_seconds % 86400) // 3600)
    mins = int((uptime_seconds % 3600) // 60)

    cpu_freq = psutil.cpu_freq()
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage('/')
    net = psutil.net_io_counters()
    addrs = psutil.net_if_addrs()
    interfaces = {k: a[0].address for k, a in addrs.items() if a and a[0].family == socket.AF_INET}

    return {
        'hostname': socket.gethostname(),
        'os': f'{platform.system()} {platform.release()}',
        'kernel': platform.release(),
        'architecture': platform.machine(),
        'uptime': f"{days}d {hours}h {mins}m",
        'cpu': {'percent': psutil.cpu_percent(interval=0.5), 'cores': psutil.cpu_count(), 'freq': f'{cpu_freq.current:.0f} MHz' if cpu_freq else 'N/A'},
        'memory': {'total': mem.total, 'used': mem.used, 'percent': mem.percent},
        'disk': {'total': disk.total, 'used': disk.used, 'free': disk.free, 'percent': disk.percent},
        'network': {'bytes_sent': net.bytes_sent, 'bytes_recv': net.bytes_recv, 'interfaces': interfaces},
        'boot_time': datetime.fromtimestamp(psutil.boot_time()).isoformat()
    }

def get_load_average():
    l1, l5, l15 = os.getloadavg()
    return {'1min': l1, '5min': l5, '15min': l15}

def get_processes():
    procs = []
    for p in psutil.process_iter(['pid', 'name', 'username', 'status', 'memory_percent', 'cpu_percent', 'create_time']):
        try:
            info = p.info
            procs.append({
                'pid': info['pid'], 'name': info['name'] or 'unknown',
                'username': info['username'] or 'root', 'status': info['status'],
                'memory_percent': round(info['memory_percent'] or 0, 2),
                'cpu_percent': round(info['cpu_percent'] or 0, 2),
                'create_time': datetime.fromtimestamp(info['create_time']).isoformat()
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return sorted(procs, key=lambda x: x['memory_percent'], reverse=True)[:100]

def kill_process(pid):
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        proc.kill()
        return True, f"Process {pid} ({name}) killed"
    except Exception as e:
        return False, str(e)

def list_services():
    try:
        out = subprocess.run(['systemctl', 'list-units', '--type=service', '--state=active', '--no-pager', '--no-legend'],
                             capture_output=True, text=True, timeout=10)
        services = []
        for line in out.stdout.strip().split('\n'):
            parts = line.split()
            if len(parts) >= 4:
                services.append({'name': parts[0], 'load': parts[1], 'active': parts[2], 'sub': parts[3], 'description': ' '.join(parts[4:])})
        return services
    except Exception as e:
        return [{'error': str(e)}]

def control_service(name, action):
    if not re.match(r'^[a-zA-Z0-9_-]+\.?service$', name) or action not in ('start', 'stop', 'restart', 'reload', 'enable', 'disable'):
        return False, "Invalid name or action"
    try:
        res = subprocess.run(['systemctl', action, name], capture_output=True, text=True, timeout=30)
        return res.returncode == 0, res.stdout + res.stderr
    except Exception as e:
        return False, str(e)

def get_firewall_rules():
    try:
        res = subprocess.run(['ufw', 'status', 'numbered', '--verbose'], capture_output=True, text=True, timeout=10)
        return res.stdout
    except Exception as e:
        return f"Error: {e}"

def add_firewall_rule(action, port, protocol='tcp', from_ip='any'):
    try:
        cmd = ['ufw', action, '-p', protocol, str(port)]
        if from_ip != 'any': cmd.extend(['from', from_ip])
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return res.returncode == 0, res.stdout
    except Exception as e:
        return False, str(e)

def delete_firewall_rule(rule_num):
    try:
        res = subprocess.run(['ufw', 'delete', str(rule_num)], capture_output=True, text=True, timeout=10)
        return res.returncode == 0, res.stdout
    except Exception as e:
        return False, str(e)

def check_updates():
    try:
        res = subprocess.run(['apt', 'list', '--upgradable'], capture_output=True, text=True, timeout=60)
        lines = res.stdout.strip().split('\n')[1:]
        updates = []
        for line in lines:
            parts = line.split()
            if len(parts) >= 3: updates.append({'name': parts[0].split('/')[0], 'current': parts[1], 'available': parts[2]})
        return updates
    except Exception as e:
        return []

def install_updates():
    try:
        res = subprocess.run(
            ['bash', '-c', 'DEBIAN_FRONTEND=noninteractive apt update && DEBIAN_FRONTEND=noninteractive apt upgrade -y'],
            capture_output=True, text=True, timeout=600
        )
        return res.returncode == 0, res.stdout[-5000:] + res.stderr[-5000:]
    except Exception as e:
        return False, str(e)

def read_log(name, lines=200):
    log_paths = {
        'syslog': '/var/log/syslog', 'auth.log': '/var/log/auth.log',
        'kern.log': '/var/log/kern.log', 'nginx': '/var/log/nginx/access.log'
    }
    path = log_paths.get(name)
    if not path: return "Log not found"
    try:
        res = subprocess.run(['tail', '-n', str(lines), path], capture_output=True, text=True, timeout=10)
        return res.stdout
    except Exception as e:
        return f"Error reading log: {e}"

def format_uptime(seconds):
    d = int(seconds // 86400)
    h = int((seconds % 86400) // 3600)
    m = int((seconds % 3600) // 60)
    return f"{d}d {h}h {m}m"