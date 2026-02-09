import winreg
import json
import os
from datetime import datetime

BASELINE_FILE = "../baseline/registry_baseline.json"
REPORT_FILE = "../logs/integrity_report.log"

def read_registry_key(root, path):
    data = {}
    try:
        with winreg.OpenKey(root, path) as key:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                    data[name] = value
                    i += 1
                except OSError:
                    break
    except Exception:
        pass
    return data

def capture_current_state(baseline):
    current = {}
    for hive in baseline["registry_data"]:
        current[hive] = {}
        root = winreg.HKEY_CURRENT_USER if hive == "HKCU" else winreg.HKEY_LOCAL_MACHINE

        for path in baseline["registry_data"][hive]:
            current[hive][path] = read_registry_key(root, path)
    return current

def compare(baseline, current):
    findings = []

    for hive in baseline:
        for path in baseline[hive]:
            base_vals = baseline[hive][path]
            curr_vals = current[hive][path]

            for key in curr_vals:
                if key not in base_vals:
                    findings.append(
                        f"[{datetime.now()}] ADDED → {hive}\\{path} : {key} = {curr_vals[key]}"
                    )
                elif curr_vals[key] != base_vals[key]:
                    findings.append(
                        f"[{datetime.now()}] MODIFIED → {hive}\\{path} : {key} | "
                        f"OLD={base_vals[key]} NEW={curr_vals[key]}"
                    )

            for key in base_vals:
                if key not in curr_vals:
                    findings.append(
                        f"[{datetime.now()}] DELETED → {hive}\\{path} : {key}"
                    )

    return findings

def save_report(findings):
    with open(REPORT_FILE, "w") as f:
        if findings:
            for line in findings:
                f.write(line + "\n")
        else:
            f.write("No integrity violations detected.\n")

def main():
    print("[*] Loading baseline registry snapshot...")
    if not os.path.exists(BASELINE_FILE) or os.path.getsize(BASELINE_FILE) == 0:
        print("[!] Baseline file missing or empty. Run baseline_creator first.")
    exit(1)

with open(BASELINE_FILE, "r") as f:
    baseline_data = json.load(f)

    print("[*] Capturing current registry state...")
    current_state = capture_current_state(baseline_data)

    print("[*] Performing integrity check...")
    findings = compare(baseline_data["registry_data"], current_state)

    save_report(findings)

    print("[+] Integrity check completed.")
    print(f"[+] Report saved to {REPORT_FILE}")

if __name__ == "__main__":
    main()
