import json
import os
from datetime import datetime
from collections import Counter, defaultdict

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LOGS_DIR = os.path.join(BASE_DIR, "logs")
REPORT_FILE = os.path.join(LOGS_DIR, "final_security_report.txt")
ALERTS_FILE = os.path.join(LOGS_DIR, "alerts.json")

def generate_report():
    os.makedirs(os.path.dirname(REPORT_FILE), exist_ok=True)


    if not os.path.exists(ALERTS_FILE) or os.path.getsize(ALERTS_FILE) == 0:
        print("[!] No alerts available. Report not generated.")
        return

    try:
        with open(ALERTS_FILE, "r", encoding="utf-8") as f:
            alerts = json.load(f)
    except json.JSONDecodeError:
        print("[!] Alerts file corrupted. Report not generated.")
        return

    severity_count = Counter(a["severity"] for a in alerts)
    source_count = Counter(a["source"] for a in alerts)

    timeline = sorted(alerts, key=lambda x: x["timestamp"])

    severity_map = {
        "HIGH": "Critical security risk requiring immediate attention",
        "MED": "Suspicious activity that should be investigated",
        "LOW": "Low-risk or informational event",
        "INFO": "Telemetry / access information"
    }

    recommendations = set()

    for a in alerts:
        if a["severity"] == "HIGH":
            recommendations.add("Immediately investigate and isolate affected system components.")
        if "Autorun" in a["title"]:
            recommendations.add("Review startup registry entries and remove unauthorized executables.")
        if "Defender" in a["title"]:
            recommendations.add("Verify Windows Defender and security policies are enabled.")
        if "UAC" in a["title"]:
            recommendations.add("Re-enable UAC and review privilege escalation risks.")
        if "Access Denied" in a["title"]:
            recommendations.add("Run monitoring agent with elevated privileges for full visibility.")

    with open(REPORT_FILE, "w", encoding="utf-8") as f:

        f.write("WINDOWS REGISTRY SECURITY MONITORING REPORT\n")
        f.write("=" * 70 + "\n")
        f.write(f"Generated On : {datetime.now()}\n")
        f.write(f"Monitoring Tool : Registry Change Monitoring System\n")
        f.write(f"Report Type : Endpoint Security Analysis\n\n")

        f.write("1. EXECUTIVE SUMMARY\n")
        f.write("-" * 70 + "\n")
        f.write(
            "This report summarizes security-relevant Windows Registry activity detected "
            "by the Registry Monitoring System. The tool continuously monitors autorun "
            "locations, security configuration keys, and malware-associated registry paths "
            "to identify persistence mechanisms, defense evasion, and suspicious behavior.\n\n"
        )

        f.write(f"Total Alerts Detected : {len(alerts)}\n")
        for sev, count in severity_count.items():
            f.write(f"{sev} Alerts : {count}\n")
        f.write("\n")

        f.write("2. MONITORING SCOPE\n")
        f.write("-" * 70 + "\n")
        f.write(
            "- Autorun persistence locations (Run / RunOnce)\n"
            "- Windows Defender and Firewall policies\n"
            "- UAC and privilege escalation-related keys\n"
            "- Malware persistence and execution indicators\n"
            "- Registry integrity deviations from baseline\n\n"
        )

        f.write("3. DETECTION OVERVIEW\n")
        f.write("-" * 70 + "\n")
        for src, count in source_count.items():
            f.write(f"{src} : {count} alerts\n")
        f.write("\n")

        f.write("4. SEVERITY ANALYSIS\n")
        f.write("-" * 70 + "\n")
        for sev, count in severity_count.items():
            f.write(f"{sev} ({severity_map.get(sev, '')}) : {count}\n")
        f.write("\n")

        f.write("5. EVENT TIMELINE\n")
        f.write("-" * 70 + "\n")
        for a in timeline:
            f.write(
                f"[{a['timestamp']}] [{a['severity']}] {a['source']} | "
                f"{a['title']}\n"
            )
        f.write("\n")

        f.write("6. DETAILED FINDINGS\n")
        f.write("-" * 70 + "\n")
        for i, a in enumerate(alerts, 1):
            f.write(f"Finding #{i}\n")
            f.write(f"Timestamp : {a['timestamp']}\n")
            f.write(f"Severity  : {a['severity']}\n")
            f.write(f"Source    : {a['source']}\n")
            f.write(f"Title     : {a['title']}\n")
            f.write(f"Details   : {a['details']}\n")
            f.write("-" * 40 + "\n")

        f.write("\n7. SECURITY RECOMMENDATIONS\n")
        f.write("-" * 70 + "\n")
        for r in recommendations:
            f.write(f"- {r}\n")
        f.write("\n")

        f.write("8. CONCLUSION\n")
        f.write("-" * 70 + "\n")
        f.write(
            "The detected registry activities indicate potential persistence mechanisms "
            "and security configuration changes that could be leveraged by malware. "
            "Continuous monitoring, timely investigation, and strict policy enforcement "
            "are recommended to reduce endpoint risk.\n"
        )

    print("[+] security report generated successfully.")

if __name__ == "__main__":
    generate_report()
