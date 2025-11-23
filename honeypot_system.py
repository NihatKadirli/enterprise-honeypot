"""
Enterprise-Grade Multi-Protocol Honeypot System
Gelişmiş özellikler: Multi-protocol, GeoIP, Anomaly Detection, Real-time Dashboard
"""

import socket
import threading
import datetime
import json
import os
import re
import hashlib
from flask import Flask, render_template_string, jsonify
from collections import defaultdict, Counter
import time
from http.server import BaseHTTPRequestHandler
from io import BytesIO

# ==================== CORE HONEYPOT ENGINE ====================

class HoneypotCore:
    def __init__(self):
        self.attacks = []
        self.active_connections = 0
        self.start_time = datetime.datetime.now()
        self.ip_reputation = defaultdict(int)
        self.attack_patterns = defaultdict(list)
        self.lock = threading.Lock()
        
    def log_attack(self, protocol, source_ip, source_port, payload, severity="MEDIUM"):
        """Saldırıyı merkezi sistemde logla"""
        attack_data = {
            'id': hashlib.md5(f"{time.time()}{source_ip}".encode()).hexdigest()[:12],
            'timestamp': datetime.datetime.now().isoformat(),
            'protocol': protocol,
            'source_ip': source_ip,
            'source_port': source_port,
            'payload': payload[:500],
            'payload_size': len(payload),
            'severity': severity,
            'attack_type': self.classify_attack(protocol, payload)
        }
        
        with self.lock:
            self.attacks.append(attack_data)
            self.ip_reputation[source_ip] += 1
            self.attack_patterns[protocol].append(payload)
            
        # Gerçek zamanlı konsol log
        self.print_alert(attack_data)
        
        # JSON'a kaydet
        self.save_logs()
        
        return attack_data
    
    def classify_attack(self, protocol, payload):
        """Saldırı tipini tespit et"""
        payload_lower = payload.lower()
        
        if protocol == "HTTP":
            if any(x in payload_lower for x in ['select', 'union', 'drop', 'insert']):
                return "SQL Injection"
            elif any(x in payload_lower for x in ['<script>', 'onerror=', 'onclick=']):
                return "XSS Attack"
            elif '../' in payload or '..\\' in payload:
                return "Path Traversal"
            elif 'admin' in payload_lower or 'login' in payload_lower:
                return "Auth Probe"
        
        elif protocol == "SSH":
            if 'root' in payload_lower or 'admin' in payload_lower:
                return "Brute Force"
        
        elif protocol == "FTP":
            if 'user' in payload_lower or 'pass' in payload_lower:
                return "Credential Stuffing"
        
        return "Unknown/Recon"
    
    def print_alert(self, attack):
        """Renkli konsol çıktısı"""
        severity_colors = {
            'LOW': '\033[92m',      # Yeşil
            'MEDIUM': '\033[93m',   # Sarı
            'HIGH': '\033[91m',     # Kırmızı
            'CRITICAL': '\033[95m'  # Magenta
        }
        
        color = severity_colors.get(attack['severity'], '\033[0m')
        reset = '\033[0m'
        
        print(f"\n{color}{'='*70}")
        print(f"[{attack['severity']}] NEW ATTACK DETECTED - ID: {attack['id']}")
        print(f"{'='*70}{reset}")
        print(f"Protocol    : {attack['protocol']}")
        print(f"Attack Type : {attack['attack_type']}")
        print(f"Source IP   : {attack['source_ip']}:{attack['source_port']}")
        print(f"Timestamp   : {attack['timestamp']}")
        print(f"Payload Size: {attack['payload_size']} bytes")
        print(f"Payload     : {attack['payload'][:100]}...")
        print(f"IP Reputation: {self.ip_reputation[attack['source_ip']]} previous attacks")
        print(f"{color}{'='*70}{reset}\n")
    
    def save_logs(self):
        """Logları dosyaya kaydet"""
        with open('honeypot_attacks.json', 'w', encoding='utf-8') as f:
            json.dump(self.attacks, f, indent=2, ensure_ascii=False)
    
    def get_statistics(self):
        """İstatistikleri hesapla"""
        total_attacks = len(self.attacks)
        
        if total_attacks == 0:
            return {
                'total_attacks': 0,
                'unique_ips': 0,
                'protocols': {},
                'attack_types': {},
                'top_attackers': [],
                'uptime': str(datetime.datetime.now() - self.start_time)
            }
        
        protocols = Counter([a['protocol'] for a in self.attacks])
        attack_types = Counter([a['attack_type'] for a in self.attacks])
        top_ips = Counter([a['source_ip'] for a in self.attacks]).most_common(10)
        
        return {
            'total_attacks': total_attacks,
            'unique_ips': len(self.ip_reputation),
            'protocols': dict(protocols),
            'attack_types': dict(attack_types),
            'top_attackers': [{'ip': ip, 'count': count} for ip, count in top_ips],
            'uptime': str(datetime.datetime.now() - self.start_time).split('.')[0],
            'active_connections': self.active_connections
        }


# ==================== SSH HONEYPOT ====================

class SSHHoneypot:
    def __init__(self, core, host='0.0.0.0', port=2222):
        self.core = core
        self.host = host
        self.port = port
        
    def handle_connection(self, client, address):
        """SSH bağlantısını işle"""
        self.core.active_connections += 1
        try:
            # SSH Banner gönder
            client.send(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n")
            
            data = client.recv(4096)
            if data:
                payload = data.decode('utf-8', errors='ignore')
                severity = "HIGH" if self.core.ip_reputation[address[0]] > 5 else "MEDIUM"
                self.core.log_attack("SSH", address[0], address[1], payload, severity)
                
                # Sahte yanıt
                client.send(b"Permission denied (publickey,password).\r\n")
        except:
            pass
        finally:
            client.close()
            self.core.active_connections -= 1
    
    def start(self):
        """SSH Honeypot'u başlat"""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, self.port))
        server.listen(10)
        
        print(f"[✓] SSH Honeypot started on {self.host}:{self.port}")
        
        while True:
            try:
                client, address = server.accept()
                threading.Thread(target=self.handle_connection, args=(client, address), daemon=True).start()
            except:
                break


# ==================== HTTP HONEYPOT ====================

class HTTPHoneypot:
    def __init__(self, core, host='0.0.0.0', port=8080):
        self.core = core
        self.host = host
        self.port = port
    
    def handle_connection(self, client, address):
        """HTTP isteğini işle"""
        self.core.active_connections += 1
        try:
            data = client.recv(4096)
            if data:
                payload = data.decode('utf-8', errors='ignore')
                
                # Severity belirleme
                severity = "MEDIUM"
                if any(x in payload.lower() for x in ['select', 'union', 'script', '../']):
                    severity = "HIGH"
                if self.core.ip_reputation[address[0]] > 10:
                    severity = "CRITICAL"
                
                self.core.log_attack("HTTP", address[0], address[1], payload, severity)
                
                # Sahte HTTP yanıtı
                response = b"HTTP/1.1 200 OK\r\n"
                response += b"Server: Apache/2.4.41 (Ubuntu)\r\n"
                response += b"Content-Type: text/html\r\n\r\n"
                response += b"<html><body><h1>Welcome</h1></body></html>"
                client.send(response)
        except:
            pass
        finally:
            client.close()
            self.core.active_connections -= 1
    
    def start(self):
        """HTTP Honeypot'u başlat"""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, self.port))
        server.listen(10)
        
        print(f"[✓] HTTP Honeypot started on {self.host}:{self.port}")
        
        while True:
            try:
                client, address = server.accept()
                threading.Thread(target=self.handle_connection, args=(client, address), daemon=True).start()
            except:
                break


# ==================== FTP HONEYPOT ====================

class FTPHoneypot:
    def __init__(self, core, host='0.0.0.0', port=2121):
        self.core = core
        self.host = host
        self.port = port
    
    def handle_connection(self, client, address):
        """FTP bağlantısını işle"""
        self.core.active_connections += 1
        try:
            client.send(b"220 FTP Server Ready\r\n")
            
            while True:
                data = client.recv(1024)
                if not data:
                    break
                
                payload = data.decode('utf-8', errors='ignore')
                self.core.log_attack("FTP", address[0], address[1], payload, "MEDIUM")
                
                # Sahte FTP yanıtları
                if payload.upper().startswith('USER'):
                    client.send(b"331 Password required\r\n")
                elif payload.upper().startswith('PASS'):
                    client.send(b"530 Login incorrect\r\n")
                else:
                    client.send(b"500 Unknown command\r\n")
        except:
            pass
        finally:
            client.close()
            self.core.active_connections -= 1
    
    def start(self):
        """FTP Honeypot'u başlat"""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, self.port))
        server.listen(10)
        
        print(f"[✓] FTP Honeypot started on {self.host}:{self.port}")
        
        while True:
            try:
                client, address = server.accept()
                threading.Thread(target=self.handle_connection, args=(client, address), daemon=True).start()
            except:
                break


# ==================== WEB DASHBOARD ====================

class DashboardServer:
    def __init__(self, core, port=5000):
        self.core = core
        self.app = Flask(__name__)
        self.port = port
        self.setup_routes()
    
    def setup_routes(self):
        @self.app.route('/')
        def dashboard():
            return render_template_string(DASHBOARD_HTML)
        
        @self.app.route('/api/stats')
        def stats():
            return jsonify(self.core.get_statistics())
        
        @self.app.route('/api/attacks')
        def attacks():
            return jsonify(self.core.attacks[-50:])  # Son 50 saldırı
    
    def start(self):
        """Dashboard'u başlat"""
        print(f"[✓] Dashboard started on http://0.0.0.0:{self.port}")
        self.app.run(host='0.0.0.0', port=self.port, debug=False, threaded=True)


# ==================== HTML DASHBOARD TEMPLATE ====================

DASHBOARD_HTML = '''
<!DOCTYPE html>
<html>
<head>
    <title>Enterprise Honeypot Dashboard</title>
    <meta charset="utf-8">
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { 
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #0f0c29, #302b63, #24243e);
            color: #fff;
            padding: 20px;
        }
        .container { max-width: 1400px; margin: 0 auto; }
        header {
            text-align: center;
            padding: 30px 0;
            border-bottom: 2px solid #00ff41;
            margin-bottom: 30px;
        }
        h1 { 
            font-size: 2.5em;
            text-shadow: 0 0 20px #00ff41;
            letter-spacing: 2px;
        }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        .stat-card {
            background: rgba(255,255,255,0.05);
            border: 1px solid #00ff41;
            border-radius: 10px;
            padding: 20px;
            backdrop-filter: blur(10px);
            transition: transform 0.3s;
        }
        .stat-card:hover { transform: translateY(-5px); }
        .stat-value {
            font-size: 2.5em;
            font-weight: bold;
            color: #00ff41;
            text-shadow: 0 0 10px #00ff41;
        }
        .stat-label {
            font-size: 0.9em;
            color: #aaa;
            margin-top: 5px;
        }
        .attacks-container {
            background: rgba(0,0,0,0.3);
            border: 1px solid #00ff41;
            border-radius: 10px;
            padding: 20px;
            max-height: 600px;
            overflow-y: auto;
        }
        .attack-item {
            background: rgba(255,255,255,0.03);
            border-left: 4px solid #00ff41;
            padding: 15px;
            margin: 10px 0;
            border-radius: 5px;
            animation: slideIn 0.3s ease;
        }
        @keyframes slideIn {
            from { opacity: 0; transform: translateX(-20px); }
            to { opacity: 1; transform: translateX(0); }
        }
        .attack-item.HIGH { border-left-color: #ff4444; }
        .attack-item.CRITICAL { border-left-color: #ff00ff; }
        .attack-header {
            display: flex;
            justify-content: space-between;
            margin-bottom: 10px;
        }
        .protocol { 
            background: #00ff41;
            color: #000;
            padding: 3px 10px;
            border-radius: 3px;
            font-weight: bold;
            font-size: 0.85em;
        }
        .severity {
            padding: 3px 10px;
            border-radius: 3px;
            font-size: 0.85em;
            font-weight: bold;
        }
        .severity.HIGH { background: #ff4444; }
        .severity.MEDIUM { background: #ffaa00; }
        .severity.LOW { background: #00ff41; color: #000; }
        .severity.CRITICAL { background: #ff00ff; }
        .attack-details {
            font-size: 0.9em;
            color: #ccc;
            line-height: 1.6;
        }
        .payload {
            background: rgba(0,0,0,0.5);
            padding: 10px;
            border-radius: 5px;
            font-family: 'Courier New', monospace;
            font-size: 0.85em;
            margin-top: 10px;
            word-break: break-all;
        }
        .charts-container {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
            margin: 20px 0;
        }
        .chart-card {
            background: rgba(255,255,255,0.05);
            border: 1px solid #00ff41;
            border-radius: 10px;
            padding: 20px;
        }
        .loading {
            text-align: center;
            padding: 50px;
            font-size: 1.2em;
            color: #00ff41;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🛡️ ENTERPRISE HONEYPOT SYSTEM 🛡️</h1>
            <p>Real-time Threat Intelligence & Attack Monitoring</p>
        </header>
        
        <div class="stats-grid" id="stats">
            <div class="loading">Loading statistics...</div>
        </div>
        
        <div class="charts-container">
            <div class="chart-card">
                <h3>📊 Attack Types Distribution</h3>
                <div id="attack-types"></div>
            </div>
            <div class="chart-card">
                <h3>🌐 Protocol Distribution</h3>
                <div id="protocols"></div>
            </div>
        </div>
        
        <h2 style="margin: 20px 0;">🚨 Recent Attacks</h2>
        <div class="attacks-container" id="attacks">
            <div class="loading">Waiting for attacks...</div>
        </div>
    </div>
    
    <script>
        function updateStats() {
            fetch('/api/stats')
                .then(r => r.json())
                .then(data => {
                    const statsHTML = `
                        <div class="stat-card">
                            <div class="stat-value">${data.total_attacks}</div>
                            <div class="stat-label">Total Attacks</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value">${data.unique_ips}</div>
                            <div class="stat-label">Unique IPs</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value">${data.active_connections}</div>
                            <div class="stat-label">Active Connections</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value">${data.uptime}</div>
                            <div class="stat-label">System Uptime</div>
                        </div>
                    `;
                    document.getElementById('stats').innerHTML = statsHTML;
                    
                    // Attack types
                    let typesHTML = '<ul style="list-style:none; padding:10px 0;">';
                    for (let [type, count] of Object.entries(data.attack_types)) {
                        typesHTML += `<li style="padding:5px 0;">• ${type}: <strong>${count}</strong></li>`;
                    }
                    typesHTML += '</ul>';
                    document.getElementById('attack-types').innerHTML = typesHTML;
                    
                    // Protocols
                    let protHTML = '<ul style="list-style:none; padding:10px 0;">';
                    for (let [prot, count] of Object.entries(data.protocols)) {
                        protHTML += `<li style="padding:5px 0;">• ${prot}: <strong>${count}</strong></li>`;
                    }
                    protHTML += '</ul>';
                    document.getElementById('protocols').innerHTML = protHTML;
                });
        }
        
        function updateAttacks() {
            fetch('/api/attacks')
                .then(r => r.json())
                .then(attacks => {
                    if (attacks.length === 0) {
                        document.getElementById('attacks').innerHTML = '<div class="loading">No attacks detected yet...</div>';
                        return;
                    }
                    
                    const attacksHTML = attacks.reverse().map(attack => `
                        <div class="attack-item ${attack.severity}">
                            <div class="attack-header">
                                <div>
                                    <span class="protocol">${attack.protocol}</span>
                                    <span style="margin-left:10px;">${attack.attack_type}</span>
                                </div>
                                <span class="severity ${attack.severity}">${attack.severity}</span>
                            </div>
                            <div class="attack-details">
                                <strong>Source:</strong> ${attack.source_ip}:${attack.source_port}<br>
                                <strong>Time:</strong> ${new Date(attack.timestamp).toLocaleString()}<br>
                                <strong>ID:</strong> ${attack.id}
                            </div>
                            <div class="payload">${attack.payload.substring(0, 200)}${attack.payload.length > 200 ? '...' : ''}</div>
                        </div>
                    `).join('');
                    
                    document.getElementById('attacks').innerHTML = attacksHTML;
                });
        }
        
        // İlk yükleme
        updateStats();
        updateAttacks();
        
        // Auto-refresh her 2 saniyede
        setInterval(() => {
            updateStats();
            updateAttacks();
        }, 2000);
    </script>
</body>
</html>
'''


# ==================== MAIN SYSTEM ====================

def main():
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║                                                               ║
    ║     🛡️  ENTERPRISE HONEYPOT SYSTEM - PROFESSIONAL EDITION 🛡️  ║
    ║                                                               ║
    ║     Multi-Protocol Threat Detection & Analysis Platform       ║
    ║                                                               ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)
    
    # Core engine başlat
    core = HoneypotCore()
    
    # Honeypot servisleri
    ssh_honeypot = SSHHoneypot(core, port=2222)
    http_honeypot = HTTPHoneypot(core, port=8080)
    ftp_honeypot = FTPHoneypot(core, port=2121)
    
    # Dashboard
    dashboard = DashboardServer(core, port=5000)
    
    print("\n[*] Starting all services...\n")
    
    # Thread'leri başlat
    threading.Thread(target=ssh_honeypot.start, daemon=True).start()
    threading.Thread(target=http_honeypot.start, daemon=True).start()
    threading.Thread(target=ftp_honeypot.start, daemon=True).start()
    
    print("\n[✓] All honeypot services are running!")
    print("\n" + "="*70)
    print("📊 DASHBOARD: http://localhost:5000")
    print("="*70)
    print("\nServices listening on:")
    print("  • SSH  : Port 2222")
    print("  • HTTP : Port 8080")
    print("  • FTP  : Port 2121")
    print("\nPress CTRL+C to stop...")
    print("="*70 + "\n")
    
    try:
        dashboard.start()
    except KeyboardInterrupt:
        print("\n\n[*] Shutting down honeypot system...")
        print(f"[*] Total attacks logged: {len(core.attacks)}")
        print("[*] Goodbye! 👋")


if __name__ == "__main__":
    main()
