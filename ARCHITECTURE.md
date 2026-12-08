
# System Architecture

```mermaid
flowchart TD
    A[Windows Registry] --> B[Registry Scanner]
    B --> C[Baseline Manager]
    C --> D[Change Detector]
    B --> D
    D --> E[Suspicious Activity Detector]
    E --> F[Continuous Monitoring]
    F --> G[Alert Manager]
    G --> H[Security Alerts JSON]
    G --> I[Monitoring Logs]
    F --> J[PDF Report Generator]
    J --> K[PDF Security Report]
```

## Module Responsibilities

| Module | Responsibility |
|---|---|
| registry_scanner.py | Reads configured registry locations |
| baseline_manager.py | Creates and loads registry baseline |
| change_detector.py | Detects added, modified and deleted values |
| suspicious_detector.py | Analyzes changes and assigns risk levels |
| monitor.py | Coordinates periodic monitoring |
| alert_manager.py | Stores alerts and writes logs |
| pdf_report.py | Generates PDF security reports |

## Data Flow

1. Read registry data.
2. Compare the current snapshot against the previous snapshot.
3. Analyze detected changes.
4. Generate security alerts.
5. Store alerts and monitoring logs.
6. Generate a PDF report when the monitoring session ends.
```
