import winreg
import json
import time
import os
from alert_engine import emit_alert

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONFIG_FILE = os.path.join(BASE_DIR, "config", "monitor_keys.json")

with open(CONFIG_FILE, "r", encoding="utf-8") as f:
    CONFIG = json.load(f)

MONITOR_ROOTS = CONFIG["monitor_roots"]
POLL_INTERVAL = 10  


HIVE_MAP = {
    "HKCU": winreg.HKEY_CURRENT_USER,
    "HKLM": winreg.HKEY_LOCAL_MACHINE
}

def normalize(val):
    try:
        return str(val)
    except Exception:
        return repr(val)

def enumerate_values(root, path):
    values = {}
    try:
        with winreg.OpenKey(root, path) as key:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                    values[name] = normalize(value)
                    i += 1
                except OSError:
                    break
    except Exception:
        pass
    return values

def enumerate_subkeys(root, path):
    subkeys = []
    try:
        with winreg.OpenKey(root, path) as key:
            i = 0
            while True:
                try:
                    subkeys.append(winreg.EnumKey(key, i))
                    i += 1
                except OSError:
                    break
    except Exception:
        pass
    return subkeys

def snapshot_root(root, path, depth, max_depth):
    data = {
        "__values__": enumerate_values(root, path)
    }

    if depth >= max_depth:
        return data

    for sub in enumerate_subkeys(root, path):
        sub_path = f"{path}\\{sub}" if path else sub
        data[sub] = snapshot_root(root, sub_path, depth + 1, max_depth)

    return data

def snapshot():
    snap = {}
    for entry in MONITOR_ROOTS:
        hive_name = entry["hive"]
        path = entry["path"]
        max_depth = entry["max_depth"]

        root = HIVE_MAP[hive_name]
        key_id = f"{hive_name}\\{path}"

        snap[key_id] = snapshot_root(root, path, 0, max_depth)

    return snap

# ================= DIFF LOGIC =================

def diff_values(base_path, old_vals, new_vals):
    for k, v in new_vals.items():
        if k not in old_vals:
            emit_alert(
                "HIGH",
                "Registry Monitor",
                "Registry Value Added",
                f"{base_path} : {k} = {v}"
            )
        elif old_vals[k] != v:
            emit_alert(
                "HIGH",
                "Registry Monitor",
                "Registry Value Modified",
                f"{base_path} : {k} : {old_vals[k]} -> {v}"
            )

    for k in old_vals:
        if k not in new_vals:
            emit_alert(
                "MED",
                "Registry Monitor",
                "Registry Value Deleted",
                f"{base_path} : {k}"
            )

def diff_snapshots(old, new, base_path=""):
    old_vals = old.get("__values__", {})
    new_vals = new.get("__values__", {})

    diff_values(base_path, old_vals, new_vals)

    old_keys = set(old.keys()) - {"__values__"}
    new_keys = set(new.keys()) - {"__values__"}

    for k in new_keys - old_keys:
        emit_alert(
            "MED",
            "Registry Monitor",
            "Registry Key Added",
            f"{base_path}\\{k}"
        )

    for k in old_keys - new_keys:
        emit_alert(
            "MED",
            "Registry Monitor",
            "Registry Key Deleted",
            f"{base_path}\\{k}"
        )

    for k in old_keys & new_keys:
        diff_snapshots(
            old[k],
            new[k],
            f"{base_path}\\{k}" if base_path else k
        )

# ================= MAIN LOOP =================

def monitor():
    print("[*] Recursive Registry Monitor started")
    print("[*] Poll interval:", POLL_INTERVAL, "seconds")

    previous = snapshot()

    while True:
        time.sleep(POLL_INTERVAL)
        current = snapshot()

        for root in previous:
            diff_snapshots(previous[root], current[root], root)

        previous = current

if __name__ == "__main__":
    monitor()