import argparse
import subprocess
import os
import sys
import signal
import json
from datetime import datetime
import time as time_module

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
AGENT_PATH = os.path.join(BASE_DIR, "agent", "registry_agent.py")
REPORT_PATH = os.path.join(BASE_DIR, "src", "report_generator.py")
PID_FILE = os.path.join(BASE_DIR, "logs", "agent.pid")
ALERTS_FILE = os.path.join(BASE_DIR, "logs", "alerts.json")

def is_running():
    if not os.path.exists(PID_FILE):
        return False
    try:
        with open(PID_FILE, "r") as f:
            pid = int(f.read())
        os.kill(pid, 0)
        return True
    except Exception:
        return False

def get_pid():
    if os.path.exists(PID_FILE):
        with open(PID_FILE, "r") as f:
            return f.read().strip()
    return "N/A"


def start_agent(args):
    if is_running():
        print("[!] Agent already running (PID:", get_pid(), ")")
        return

    os.makedirs(os.path.dirname(PID_FILE), exist_ok=True)

    process = subprocess.Popen(
        ["python", AGENT_PATH],
        creationflags=subprocess.CREATE_NEW_CONSOLE
    )

    # Give agent time to initialize
    time_module.sleep(1)

    # Check if process is still alive
    if process.poll() is not None:
        print("[!] Agent failed to start (process exited immediately)")
        return

    # Save PID only if agent is alive
    with open(PID_FILE, "w") as f:
        f.write(str(process.pid))

    print("[+] Registry monitoring agent started")
    print("    PID:", process.pid)


def stop_agent(args):
    if not os.path.exists(PID_FILE):
        print("[!] Agent is not running")
        return

    pid = get_pid()

    try:
        subprocess.run(
            ["taskkill", "/PID", pid, "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        print(f"[+] Stopped agent (PID: {pid})")
    except Exception as e:
        print("[!] Failed to stop agent:", e)

    if os.path.exists(PID_FILE):
        os.remove(PID_FILE)


def status_agent(args):
    print("Registry Monitoring Agent Status")
    print("--------------------------------")

    if is_running():
        print("Status   : RUNNING")
        print("PID      :", get_pid())
    else:
        print("Status   : STOPPED")

    if not os.path.exists(ALERTS_FILE) or os.path.getsize(ALERTS_FILE) == 0:
        print("Alerts   : 0")
        return

    try:
        with open(ALERTS_FILE, "r", encoding="utf-8") as f:
            alerts = json.load(f)
    except json.JSONDecodeError:
        print("Alerts   : Unknown (corrupted alert store)")
        return

    print("Alerts   :", len(alerts))

    if alerts:
        last = alerts[-1]
        print("Last Alert:")
        print("  Time    :", last.get("timestamp", "N/A"))
        print("  Severity:", last.get("severity", "N/A"))
        print("  Title   :", last.get("title", "N/A"))


def generate_report(args):
    print("[*] Generating security report...")
    subprocess.run(["python", REPORT_PATH])
    print("[+] Report generation completed")

def scan_once(args):
    print("[*] Running one-time registry scan...")
    subprocess.run(["python", AGENT_PATH, "--oneshot"])
    print("[+] Scan completed")


def main():
    parser = argparse.ArgumentParser(
        prog="regismon",
        description="Registry Monitoring & Detection"
    )

    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("start", help="Start registry monitoring agent")
    subparsers.add_parser("stop", help="Stop registry monitoring agent")
    subparsers.add_parser("status", help="Show agent status and alert summary")
    subparsers.add_parser("report", help="Generate consolidated security report")
    subparsers.add_parser("scan", help="Run one-time registry scan")

    args = parser.parse_args()

    if args.command == "start":
        start_agent(args)
    elif args.command == "stop":
        stop_agent(args)
    elif args.command == "status":
        status_agent(args)
    elif args.command == "report":
        generate_report(args)
    elif args.command == "scan":
        scan_once(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
