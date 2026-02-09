import os
import sys

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, BASE_DIR)

import winreg
import time
from datetime import datetime

from src.alert_engine import emit_alert
from src.malware_behavior_detector import run_detection
from src.indicators import SUSPICIOUS_RULES

POLL_INTERVAL = 5 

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

ONESHOT = "--oneshot" in sys.argv


def read_values(root, path):
    values = {}
    try:
        with winreg.OpenKey(root, path) as key:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                    values[name] = value
                    i += 1
                except OSError:
                    break
    except PermissionError:
        emit_alert(
            "INFO",
            "Registry Agent",
            "Registry Access Denied",
            path
        )
    except FileNotFoundError:
        pass
    return values

def snapshot():
    snap = {}
    for hive, paths in REGISTRY_PATHS.items():
        snap[hive] = {}
        root = winreg.HKEY_CURRENT_USER if hive == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        for path in paths:
            snap[hive][path] = read_values(root, path)
    return snap


def diff(old, new):
    for hive in old:
        for path in old[hive]:
            old_vals = old[hive][path]
            new_vals = new[hive][path]

            
            for k, v in new_vals.items():
                if k not in old_vals:
                    emit_alert(
                        "HIGH",
                        "Registry Monitor",
                        "Autorun Value Added",
                        f"{hive}\\{path} : {k} = {v}"
                    )
                elif old_vals[k] != v:
                    emit_alert(
                        "HIGH",
                        "Registry Monitor",
                        "Autorun Value Modified",
                        f"{hive}\\{path} : {k} : {old_vals[k]} -> {v}"
                    )

            
            for k in old_vals:
                if k not in new_vals:
                    emit_alert(
                        "MED",
                        "Registry Monitor",
                        "Autorun Value Deleted",
                        f"{hive}\\{path} : {k}"
                    )


def run_agent():
    print("[*] Registry Agent started")
    print("[*] Poll interval:", POLL_INTERVAL, "seconds")

    previous = snapshot()

    while True:
        time.sleep(POLL_INTERVAL)
        current = snapshot()
        diff(previous, current)

        run_detection(SUSPICIOUS_RULES)

        previous = current


if __name__ == "__main__":
    if ONESHOT:
        print("[*] Running one-time registry scan")
        prev = snapshot()
        curr = snapshot()
        diff(prev, curr)
        run_detection(SUSPICIOUS_RULES)
        sys.exit(0)

    run_agent()
