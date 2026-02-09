from datetime import datetime
import json
import os

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ALERTS_FILE = os.path.join(BASE_DIR, "logs", "alerts.json")

def emit_alert(severity, source, title, details):
    alert = {
        "timestamp": str(datetime.now()),
        "severity": severity,
        "source": source,
        "title": title,
        "details": details
    }

    os.makedirs(os.path.dirname(ALERTS_FILE), exist_ok=True)

    if not os.path.exists(ALERTS_FILE) or os.path.getsize(ALERTS_FILE) == 0:
        data = []
    else:
        try:
            with open(ALERTS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        except json.JSONDecodeError:
            data = []

    data.append(alert)

    with open(ALERTS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)