# 🛡️ Windows Registry Change Monitoring System

A real-time, CLI-driven Windows Registry Monitoring and Detection system designed to identify malicious persistence techniques, security policy tampering, and suspicious registry behavior using an industry-aligned endpoint monitoring architecture.

---

## 📌 Project Overview

The **Windows Registry Change Monitoring System** is a lightweight endpoint security tool that continuously monitors security-critical areas of the Windows Registry, detects suspicious changes in real time, and generates SOC-style security reports.

The system is designed to resemble **real-world endpoint monitoring and EDR agents**, using:
- A background monitoring agent
- Config-driven registry scope
- Structured alerting
- CLI-based lifecycle control
- Professional incident reporting

---

## 🎯 Objectives

- Detect real-time registry modifications related to:
  - Malware persistence
  - Autorun abuse
  - Security feature tampering
- Provide **low-noise, high-signal alerts**
- Maintain **performance safety** using depth-controlled monitoring
- Generate **industry-grade security reports**
- Demonstrate endpoint monitoring concepts used in SOC and Blue Team environments

---

## 🧠 Architecture Overview

```
┌────────────────────────────┐
│        CLI (regismon)      │
│  start | stop | status    │
│  report | scan             │
└──────────────┬─────────────┘
               │
┌──────────────▼─────────────┐
│   Registry Monitoring Agent │
│   (background process)      │
│  - Polling                  │
│  - Recursive monitoring     │
│  - Change detection         │
└──────────────┬─────────────┘
               │
┌──────────────▼─────────────┐
│     Alert Engine            │
│  - Structured alerts       │
│  - alerts.json             │
└──────────────┬─────────────┘
               │
┌──────────────▼─────────────┐
│   Report Generator          │
│  - SOC-style report         │
│  - Severity & timeline      │
└────────────────────────────┘
```
## 🏗️ System Architecture

The following diagram illustrates the high-level architecture of the Windows Registry Change Monitoring System, including the CLI controller, background monitoring agent, detection engine, alert pipeline, and reporting module.

![System Architecture](/architecture_pic.png)

---

## ⚙️ Monitoring Strategy (Design Decision)

Instead of monitoring the **entire registry blindly**, the system uses a **config-driven recursive approach**.

### Why not monitor everything?
- Entire registry monitoring causes excessive noise
- Severe performance overhead
- High false positives
- Not how enterprise tools operate

### What is monitored instead?
- High-risk registry roots
- Controlled recursion depth
- Security-relevant areas only

---

## 🔧 Configuration (monitor_config.json)

```json
{
  "monitor_roots": [
    {
      "hive": "HKCU",
      "path": "Software",
      "max_depth": 2
    },
    {
      "hive": "HKLM",
      "path": "Software",
      "max_depth": 2
    },
    {
      "hive": "HKLM",
      "path": "SYSTEM\\CurrentControlSet\\Services",
      "max_depth": 1
    }
  ]
}
```

### What this covers:
- User-level malware persistence
- System-wide software persistence
- Service-based persistence techniques
- Registry key & value changes

---

## 🚨 Detection Capabilities

### Registry Monitoring
- Registry **value addition**
- Registry **value modification**
- Registry **value deletion**
- Registry **key creation**
- Registry **key deletion**
- Recursive monitoring with depth limits

### Malware Behavior Detection
- Autorun abuse
- Defender tampering
- Security policy modification
- Persistence indicators
- Suspicious registry patterns

---

## 🧑‍💻 CLI Usage (Industry-Style)

### Start monitoring agent
```bash
python cli/regismon.py start
```

### Stop monitoring agent
```bash
python cli/regismon.py stop
```

### Check agent status
```bash
python cli/regismon.py status
```

### Generate security report
```bash
python cli/regismon.py report
```

---

## 📄 Alerting System

All detections are written as structured JSON entries:

```json
{
  "timestamp": "2026-02-09 12:31:05",
  "severity": "HIGH",
  "source": "Registry Monitor",
  "title": "Registry Value Added",
  "details": "HKCU\\Software\\...\\Run : EvilTest = C:\\evil.exe"
}
```

Alerts are centralized in:
```
logs/alerts.json
```

---

## 📊 Security Report

The system generates an **industry-level security report** containing:

- Executive Summary
- Monitoring Scope
- Severity Breakdown
- Detection Timeline
- Detailed Findings
- Security Recommendations
- Conclusion

Report Location:
```
logs/final_security_report.txt
```

---

## 🧪 Example Use Case

1. Start agent
2. Attacker adds persistence via registry
3. Registry change detected in real time
4. Alert generated
5. SOC-style report generated on demand

---

## 🧠 Key Technical Highlights

- Background agent architecture
- CLI-controlled lifecycle
- Recursive registry monitoring with depth control
- Low-noise detection strategy
- Absolute path handling (Windows-safe)
- Fault-tolerant alerting
- Industry-aligned design philosophy

---

## 🎓 Academic & Industry Relevance

This project demonstrates:
- Endpoint monitoring principles
- Registry forensics
- Blue Team detection logic
- SOC reporting workflows
- Secure system design trade-offs

Suitable for:
- Academic projects
- Cybersecurity portfolios
- SOC / Blue Team interviews
- Endpoint security demonstrations

---

## 🏁 Conclusion

The Windows Registry Change Monitoring System is a practical implementation of real-world endpoint monitoring concepts. By combining controlled registry scope, continuous monitoring, and professional reporting, the system effectively balances visibility, performance, and usability — aligning closely with enterprise endpoint security tooling.

---

## 👨‍💻 Author

Developed as a cybersecurity-focused endpoint monitoring project with an emphasis on real-world design, stability, and detection accuracy.

