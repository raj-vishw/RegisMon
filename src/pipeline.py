import os
import subprocess

MODULES = [
    "baseline_creator.py",
    "integrity_checker.py",
    "malware_behavior_detector.py",
    "report_generator.py"
]

def run_pipeline():
    print("[*] Starting Windows Registry Monitoring Pipeline...\n")

    for module in MODULES:
        print(f"[+] Running {module}")
        subprocess.run(["python", module], check=False)
        print("-" * 40)

    print("[✓] Pipeline execution completed.")

if __name__ == "__main__":
    run_pipeline()
