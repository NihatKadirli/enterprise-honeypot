# 🛡️ Enterprise Honeypot System

Multi-protocol honeypot system for cybersecurity threat detection and analysis.

![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)

## View

<img width="1547" height="745" alt="Ekran görüntüsü 2025-11-23 212214" src="https://github.com/user-attachments/assets/12fb8208-87e3-4b14-b150-02553e1674e0" />

## ✨ Features

- **Multi-Protocol Support**: SSH, HTTP, FTP honeypots
- **Real-time Dashboard**: Live attack monitoring and statistics
- **Smart Detection**: Automatic attack classification (SQL Injection, XSS, Path Traversal, Brute Force)
- **IP Reputation System**: Track repeat attackers
- **JSON Logging**: Structured attack logs for analysis

## 🚀 Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run honeypot
python3 honeypot_system.py

# Access dashboard
http://localhost:5000
```

## 🎯 Services

- **SSH Honeypot**: Port 2222
- **HTTP Honeypot**: Port 8080  
- **FTP Honeypot**: Port 2121
- **Dashboard**: Port 5000

## 🧪 Testing

```bash
# Test SSH
ssh root@localhost -p 2222

# Test HTTP (SQL Injection)
curl "http://localhost:8080/?id=1' OR '1'='1"

# Test FTP
ftp localhost 2121
```

## 📊 Attack Detection

- SQL Injection
- Cross-Site Scripting (XSS)
- Path Traversal
- SSH Brute Force
- FTP Credential Stuffing

## 📝 Logs

All attacks are logged to `honeypot_attacks.json`

```bash
# View logs
cat honeypot_attacks.json | python3 -m json.tool
```

## ⚠️ Security Notice

**For educational and research purposes only.**  
Run on isolated network/VM, not on production servers.

## 📄 License

MIT License - See LICENSE file for details.


