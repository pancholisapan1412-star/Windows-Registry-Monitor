# Windows Registry Monitoring & Suspicious Activity Detection System

A Python-based Windows security monitoring tool designed to monitor sensitive Windows Registry locations, detect suspicious changes, generate security alerts, and produce automated PDF security reports.

## Project Overview

The Windows Registry stores important configuration settings for the Windows operating system and installed applications. Attackers may abuse certain registry locations to establish persistence, modify security settings, or execute malicious programs.

This project monitors selected registry locations, compares current registry data against a stored baseline, identifies changes, evaluates suspicious activity, and generates security reports.

**This project performs read-only registry monitoring. It does not automatically modify or delete registry entries.**

## Key Features

- **Registry Scanning:** Scans selected Windows Registry locations.
- **Baseline Management:** Creates baseline snapshots of registry data.
- **Change Detection:** Identifies added, modified, and deleted registry values.
- **Suspicious Activity Detection:** Evaluates registry changes using predefined detection rules.
- **Risk Classification:** Assigns LOW, MEDIUM, HIGH, and CRITICAL risk levels.
- **Continuous Monitoring:** Periodically monitors configured registry locations.
- **Security Alert Management:** Stores detected alerts in JSON format.
- **Activity Logging:** Maintains monitoring logs for investigation.
- **PDF Security Reports:** Generates PDF reports containing monitoring results and suspicious alerts.
- **Automated Testing:** Uses pytest to validate project components.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.12 | Core programming language |
| Windows Registry (winreg) | Registry access |
| ReportLab | PDF report generation |
| JSON | Baseline and alert storage |
| Logging | Security event logging |
| Pytest | Automated testing |
| PowerShell | Windows command execution |

## Project Architecture

```text
Windows-Registry-Monitor/
│
├── main.py
├── config.py
│
├── modules/
│   ├── __init__.py
│   ├── registry_scanner.py
│   ├── baseline_manager.py
│   ├── change_detector.py
│   ├── suspicious_detector.py
│   ├── monitor.py
│   ├── alert_manager.py
│   └── pdf_report.py
│
├── tests/
│   ├── __init__.py
│   ├── test_alert_manager.py
│   ├── test_change_detector.py
│   ├── test_monitor.py
│   ├── test_pdf_report.py
│   └── test_suspicious_detector.py
│
├── data/
├── logs/
├── reports/
│
├── screenshots/
│   ├── registry_scanner.png
│   ├── suspicious_alerts.png
│   ├── pdf_report.png
│   └── test_results.png
│
└── README.md
```

## Monitoring Workflow

1. Scan selected Windows Registry locations.
2. Load the previously created registry baseline.
3. Compare current registry data against the previous snapshot.
4. Identify added, modified, and deleted registry values.
5. Analyze detected changes using suspicious activity detection rules.
6. Assign risk levels to suspicious changes.
7. Save security alerts in JSON format.
8. Record monitoring activity in log files.
9. Generate a PDF security report.

## Detection Capabilities

The system evaluates registry changes using predefined indicators, including:

- Suspicious executable paths.
- Unexpected startup registry modifications.
- Suspicious command interpreters and scripting utilities.
- Encoded PowerShell command indicators.
- Unexpected Windows Winlogon configuration changes.
- Changes involving selected Windows Defender registry locations.

### Risk Classification

| Risk Level | Description |
|---|---|
| LOW | Low-risk or informational change |
| MEDIUM | Change requiring investigation |
| HIGH | Potentially suspicious registry activity |
| CRITICAL | Highly sensitive registry modification requiring immediate investigation |

Risk levels are rule-based indicators, not proof of malicious activity. Legitimate software installations and Windows updates may also generate alerts.

## Installation

### Requirements

- Windows 10 or Windows 11
- Python 3.12
- PowerShell
- Internet connection for installing Python packages

### Step 1: Clone the repository

```powershell
git clone YOUR_GITHUB_REPOSITORY_URL
```

Replace the placeholder with your actual GitHub repository URL.

### Step 2: Navigate to the project

```powershell
cd Windows-Registry-Monitor
```

### Step 3: Create a virtual environment

```powershell
python -m venv .venv
```

### Step 4: Activate the virtual environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### Step 5: Install dependencies

```powershell
python -m pip install reportlab pytest
```

## Usage

Run the commands from the project root directory.

### Run the complete Registry Monitoring System

```powershell
python main.py
```

This executes the main monitoring pipeline, including registry scanning, change detection, suspicious activity analysis, security alerts, and monitoring summary.

### Run automated tests

```powershell
python -m pytest tests -v
```

### Run the continuous monitoring module

```powershell
python -m modules.monitor
```

Press `Ctrl + C` to stop continuous monitoring.

### Refresh the registry baseline

```powershell
python -m modules.baseline_manager
```

**Note:** Creating a new baseline changes the comparison reference. Do not refresh it casually when investigating unexpected changes.

## Output Files

| File | Description |
|---|---|
| `data/baseline.json` | Stored registry baseline |
| `logs/security_alerts.json` | Security alert history |
| `logs/registry_monitor.log` | Monitoring activity logs |
| `reports/registry_security_report.pdf` | Generated PDF security report |

The latest PDF report is saved to the default location and may be overwritten when another report is generated.

## Testing

The project includes automated tests for:

- Registry change detection.
- Suspicious activity detection.
- Monitoring change comparisons.
- Security alert management.
- PDF report generation.

**Latest verified test result: 16 tests passed successfully.**

```text
============================= test session starts =============================
collected 16 items

16 passed
============================== 16 passed ==============================
```

## Security Considerations

- Registry monitoring is read-only.
- Alerts should be investigated before concluding that activity is malicious.
- Detection rules may generate false positives.
- Baseline files should be protected against unauthorized modification.
- Do not publish real usernames, Windows SIDs, personal file paths, or sensitive registry information in screenshots or reports.

## Project Limitations

- Monitoring is limited to configured registry locations.
- Detection depends on predefined rules.
- The system does not provide enterprise-scale real-time event monitoring.
- A registry change alone cannot establish that a system has been compromised.
- Monitoring uses periodic scans rather than continuous event-driven registry notifications.

## Future Improvements

- Integrate Sysmon and Windows Event Logs.
- Add MITRE ATT&CK technique mapping.
- Improve detection rules to reduce false positives.
- Develop a real-time monitoring interface.
- Add email or dashboard-based security notifications.
- Introduce historical alert analysis and visualizations.

## Author

**Sapan Pancholi**

Cybersecurity | SOC Analyst | Security Monitoring

- GitHub: Add your GitHub profile URL
- LinkedIn: https://linkedin.com/in/sapan-p-56a979267

---

*Educational cybersecurity project developed for Windows security monitoring, suspicious activity detection, and SOC investigation practice.*

## Screenshots

### 1. Registry Scanner

![Registry Scanner](screenshots/registry_scanner.png)

### 2. Suspicious Activity Detection

![Suspicious Alerts](screenshots/suspicious_alerts.png)

### 3. PDF Security Report

![PDF Report](screenshots/pdf_report.png)

### 4. Automated Testing

![Test Results](screenshots/test_results.png)
