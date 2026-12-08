
import json

from modules.alert_manager import (
    save_alerts,
    log_scan_summary,
    ALERT_FILE
)


def test_save_security_alert():

    test_alert = {
        "target": "HKCU_Run",
        "value_name": "TestApp",
        "change_type": "ADDED",
        "risk": "HIGH",
        "reason": "Suspicious executable path detected."
    }

    # Save the first alert
    save_alerts([test_alert])

    assert ALERT_FILE.exists()

    with open(ALERT_FILE, "r", encoding="utf-8") as file:
        saved_alerts = json.load(file)

    assert len(saved_alerts) >= 1

    assert saved_alerts[-1]["value_name"] == "TestApp"
    assert saved_alerts[-1]["risk"] == "HIGH"
    assert "timestamp" in saved_alerts[-1]

    print("PASS: Security alert saved successfully!")


def test_preserve_previous_alerts():

    with open(ALERT_FILE, "r", encoding="utf-8") as file:
        old_alerts = json.load(file)

    old_count = len(old_alerts)

    second_alert = {
        "target": "HKCU_Run",
        "value_name": "AnotherTestApp",
        "change_type": "ADDED",
        "risk": "MEDIUM",
        "reason": "Test alert."
    }

    save_alerts([second_alert])

    with open(ALERT_FILE, "r", encoding="utf-8") as file:
        new_alerts = json.load(file)

    assert len(new_alerts) == old_count + 1

    print("PASS: Previous alerts preserved!")


def test_logging():

    log_scan_summary(3, 1)

    print("PASS: Monitoring summary logged!")


if __name__ == "__main__":

    test_save_security_alert()
    test_preserve_previous_alerts()
    test_logging()

    print("\nAll Alert Manager tests passed!")
