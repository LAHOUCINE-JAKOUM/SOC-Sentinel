# ============================================================
# SOC-Sentinel — Offline Log Analysis Demo
# Author: LAHOUCINE JAKOUM
# GitHub: github.com/houssainjacoum91-hue
# ============================================================

import ipaddress
import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

BANNER = """
╔══════════════════════════════════════════════════════════╗
║        SOC-SENTINEL — Offline Log Analysis Demo          ║
║        Author: LAHOUCINE JAKOUM  |  Morocco 🇲🇦           ║
║        github.com/houssainjacoum91-hue                   ║
╚══════════════════════════════════════════════════════════╝
"""

# Static demonstration indicators only; no reputation service is queried.

DEMO_INDICATORS = {
    "ips": [
        "203.0.113.45", "198.51.100.10", "192.0.2.66",
    ],
    "ransomware_signatures": [
        "wannacry", "lockbit", "ryuk", "conti", "revil", "blackcat"
    ],
    "c2_domains": [
        "malware-c2.example", "botnet-master.example", "evil-payload.example",
        "data-exfil.example", "ransomware-host.example"
    ],
    "attack_patterns": {
        "sql_injection"    : r"(union|select|insert|drop|delete|exec|sleep|benchmark)",
        "xss"              : r"(<script|onerror|alert\(|javascript:|eval\()",
        "path_traversal"   : r"(\.\./|\.\.\\|%2e%2e)",
        "cmd_injection"    : r"(;|\||&&|\$\(|`|>\s*/dev)",
        "brute_force"      : r"(admin|root|password|123456|letmein)",
        "port_scan"        : r"(nmap|masscan|zmap|unicornscan)",
        "data_exfiltration": r"(base64|wget|curl.*http|powershell.*download)",
    }
}

IPV4_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def parse_log(raw_log: str) -> dict:
    ips = []
    for candidate in IPV4_PATTERN.findall(raw_log):
        try:
            address = str(ipaddress.IPv4Address(candidate))
        except ipaddress.AddressValueError:
            continue
        if address not in ips:
            ips.append(address)
    return {
        "timestamp" : datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "raw"       : raw_log,
        "length"    : len(raw_log),
        "entropy"   : _entropy(raw_log),
        "has_ip"    : bool(ips),
        "ip"        : ips[0] if ips else "",
        "ips"       : ips,
    }

def _entropy(s: str) -> float:
    if not s: return 0.0
    counts = Counter(s)
    total  = len(s)
    return round(-sum((c/total)*math.log2(c/total) for c in counts.values()), 3)

def detect_threats(log: dict) -> list:
    alerts = []
    raw    = log["raw"].lower()

    # Pattern matching
    for attack, pattern in DEMO_INDICATORS["attack_patterns"].items():
        if re.search(pattern, raw, re.I):
            alerts.append({
                "type"    : attack.replace("_", " ").title(),
                "severity": _severity(attack),
                "detail"  : f"Pattern matched: {attack}",
            })

    # IP reputation check
    for ip in log.get("ips", []):
        if ip in DEMO_INDICATORS["ips"]:
            alerts.append({
                "type"    : "Demo Indicator Match",
                "severity": "CRITICAL",
                "detail"  : f"Configured demonstration indicator matched: {ip}",
            })

    # Ransomware signatures
    for sig in DEMO_INDICATORS["ransomware_signatures"]:
        if sig in raw:
            alerts.append({
                "type"    : "Demo Signature Match",
                "severity": "CRITICAL",
                "detail"  : f"Configured demonstration signature matched: {sig}",
            })

    # C2 domain check
    for domain in DEMO_INDICATORS["c2_domains"]:
        if domain in raw:
            alerts.append({
                "type"    : "Demo Domain Indicator",
                "severity": "CRITICAL",
                "detail"  : f"Configured demonstration domain matched: {domain}",
            })

    # Entropy-based obfuscation detection
    if log["entropy"] >= 5.8:
        alerts.append({
            "type"    : "Obfuscation",
            "severity": "HIGH",
            "detail"  : f"High entropy detected: {log['entropy']}",
        })

    return alerts

def _severity(attack_type: str) -> str:
    critical = ["cmd_injection", "data_exfiltration", "ransomware"]
    high     = ["sql_injection", "xss", "c2_communication"]
    medium   = ["path_traversal", "port_scan", "brute_force"]
    if attack_type in critical: return "CRITICAL"
    if attack_type in high:     return "HIGH"
    if attack_type in medium:   return "MEDIUM"
    return "LOW"

# Static recommendation text only; no response action is executed.

RESPONSE_PLAYBOOK = {
    "CRITICAL": [
        "🔴 ISOLATE affected system immediately",
        "📸 Capture memory dump & forensic image",
        "🚨 Escalate to Incident Response Team",
        "📝 Open P1 ticket — notify CISO",
        "🔒 Block source IP at perimeter firewall",
    ],
    "HIGH": [
        "🟠 Block source IP/domain",
        "📊 Increase logging verbosity",
        "🔍 Launch threat hunting session",
        "📝 Open P2 ticket",
    ],
    "MEDIUM": [
        "🟡 Add to watchlist",
        "📋 Log and monitor for 24h",
        "🔔 Notify SOC team",
    ],
    "LOW": [
        "🟢 Log event",
        "📈 Update baseline metrics",
    ],
}

def recommend_response(alerts: list) -> dict:
    if not alerts:
        return {"status": "CLEAN", "actions": ["✅ No threats detected"]}

    max_severity = max(alerts, key=lambda a: ["LOW","MEDIUM","HIGH","CRITICAL"].index(a["severity"]))
    actions      = RESPONSE_PLAYBOOK.get(max_severity["severity"], [])
    return {
        "status"  : max_severity["severity"],
        "trigger" : max_severity["type"],
        "actions" : actions,
    }

SEVERITY_ICON = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🟢","CLEAN":"✅"}

def run_soc(logs: list):
    print(BANNER)
    print(f"  {'─'*56}")
    print(f"  📡 Processing {len(logs)} log entries...")
    print(f"  {'─'*56}\n")

    stats = defaultdict(int)
    total_alerts = 0

    for i, raw_log in enumerate(logs, 1):
        log     = parse_log(raw_log)
        alerts  = detect_threats(log)
        recommendation = recommend_response(alerts)
        status  = recommendation["status"]
        icon    = SEVERITY_ICON.get(status, "⚪")

        print(f"  [{i:02d}] {icon} [{status}]")
        print(f"       Log: {raw_log[:65]}...")

        if alerts:
            for alert in alerts:
                sev_icon = SEVERITY_ICON.get(alert["severity"],"⚪")
                print(f"       {sev_icon} {alert['type']}: {alert['detail']}")
            print(f"       ⚡ Suggested next step: {recommendation['actions'][0]}")
            stats[status] += 1
            total_alerts  += len(alerts)
        print()

    # Summary
    print(f"  {'═'*56}")
    print(
        "  📊 SOC SUMMARY REPORT — "
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')} UTC"
    )
    print(f"  {'─'*56}")
    print(f"  Total logs analyzed : {len(logs)}")
    print(f"  Total alerts        : {total_alerts}")
    print(f"  🔴 CRITICAL : {stats['CRITICAL']}  🟠 HIGH : {stats['HIGH']}  "
          f"🟡 MEDIUM : {stats['MEDIUM']}  🟢 LOW : {stats['LOW']}")
    print(f"  {'═'*56}\n")

DEMO_LOGS = [
    "GET /search?q=normal+query HTTP/1.1 200 Mozilla/5.0",
    "POST /login user=admin&pass=root HTTP/1.1 401",
    "GET /page?id=1 UNION SELECT username,password FROM users-- HTTP/1.1",
    "GET /file?path=../../etc/passwd HTTP/1.1 403",
    "Connection to malware-c2.example:4444 established from 203.0.113.45",
    "Process created: powershell.exe -enc base64encodedpayload==",
    "Ransomware signature detected: lockbit encryption started",
    "POST /comment msg=<script>alert(document.cookie)</script>",
    "PING sweep from 198.51.100.10 — 254 hosts scanned via nmap",
    "SSH login success: root@192.0.2.10 from 192.0.2.66",
]

if __name__ == "__main__":
    run_soc(DEMO_LOGS)
