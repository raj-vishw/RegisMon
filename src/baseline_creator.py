import winreg
import json
from datetime import datetime
import os

BASELINE_FILE = "../baseline/registry_baseline.json"

REGISTRY_PATHS = {
    "HKCU": [
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
    ],
    "HKLM": [
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
    ]
}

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

def create_baseline():
    baseline = {
        "created_at": str(datetime.now()),
        "registry_data": {}
    }

    for hive, paths in REGISTRY_PATHS.items():
        baseline["registry_data"][hive] = {}
        root = winreg.HKEY_CURRENT_USER if hive == "HKCU" else winreg.HKEY_LOCAL_MACHINE

        for path in paths:
            baseline["registry_data"][hive][path] = read_registry_key(root, path)

    os.makedirs("../baseline", exist_ok=True)
    with open(BASELINE_FILE, "w") as f:
        json.dump(baseline, f, indent=4)

    print("[+] Registry baseline created successfully.")

if __name__ == "__main__":
    create_baseline()
