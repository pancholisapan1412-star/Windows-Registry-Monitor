
import json
import logging
from pathlib import Path
from datetime import datetime


# ==========================================
# PROJECT DIRECTORY CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent

LOG_DIR = BASE_DIR / "logs"

ALERT_FILE = LOG_DIR / "security_alerts.json"

LOG_FILE = LOG_DIR / "registry_monitor.log"

# Create logs directory automatically
LOG_DIR.mkdir(parents=True, exist_ok=True)


# ==========================================
# LOGGING CONFIGURATION
# ==========================================

logging.basicConfig(
    filename=str(LOG_FILE),
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    encoding="utf-8",
    force=True
)

logger = logging.getLogger("RegistryMonitor")


# ==========================================
# SAVE SECURITY ALERTS
# ==========================================

def save_alerts(alerts):

    if not alerts:
        logger.info("No suspicious registry activity detected.")
        print("No alerts to save.")
        return

    # Load existing alerts
    if ALERT_FILE.exists():

        try:
            with open(ALERT_FILE, "r", encoding="utf-8") as file:
                existing_alerts = json.load(file)

            if not isinstance(existing_alerts, list):
                raise ValueError("Alert file must contain a JSON list.")

        except json.JSONDecodeError as error:
            raise ValueError(
                "Alert file contains invalid JSON. "
                "Preserve and inspect it before continuing."
            ) from error

    else:
        existing_alerts = []

    # Add timestamp and save new alerts
    for alert in alerts:

        alert_record = {
            "timestamp": datetime.now().isoformat(
                timespec="seconds"
            ),
            **alert
        }

        existing_alerts.append(alert_record)

        # Log alert using correct field names
        logger.warning(
            "Security alert: %s | Target: %s | Value: %s",
            alert.get("risk_level", "UNKNOWN"),
            alert.get("target", "UNKNOWN"),
            alert.get("value_name", "UNKNOWN")
        )

    # Save all alerts without deleting previous records
    with open(ALERT_FILE, "w", encoding="utf-8") as file:

        json.dump(
            existing_alerts,
            file,
            indent=4,
            ensure_ascii=False,
            default=str
        )

    print(f"\n{len(alerts)} new alert(s) saved successfully.")
    print("Alert file:", ALERT_FILE)


# ==========================================
# SAVE MONITORING SUMMARY
# ==========================================

def log_scan_summary(changes_count, alerts_count):

    logger.info(
        "Scan completed | Changes: %s | Alerts: %s",
        changes_count,
        alerts_count
    )

    print("\nMonitoring summary logged successfully.")


# ==========================================
# LOG MONITORING ERRORS
# ==========================================

def log_error(error_message):

    logger.error("Monitoring error: %s", error_message)

    print("Error logged successfully.")


# ==========================================
# DISPLAY LOG FILE LOCATIONS
# ==========================================

def show_log_location():

    print("\n===== LOG FILE LOCATIONS =====")

    print("Security alerts:", ALERT_FILE)

    print("Monitoring log:", LOG_FILE)


# ==========================================
# MAIN EXECUTION
# ==========================================

if __name__ == "__main__":

    print("Security Alert Manager initialized.")

    show_log_location()
