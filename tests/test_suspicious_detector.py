
from modules.suspicious_detector import analyze_changes


def get_test_changes():

    return [
        {
            "target": "HKCU_Run",
            "value_name": "WindowsUpdate",
            "change_type": "ADDED",
            "old_value": None,
            "new_value": {
                "value_name": "WindowsUpdate",
                "value_data": r"C:\Users\Public\update.exe",
                "value_type": "REG_SZ"
            }
        },
        {
            "target": "Windows_Winlogon",
            "value_name": "Shell",
            "change_type": "MODIFIED",
            "old_value": {
                "value_name": "Shell",
                "value_data": "explorer.exe",
                "value_type": "REG_SZ"
            },
            "new_value": {
                "value_name": "Shell",
                "value_data": "unknown.exe",
                "value_type": "REG_SZ"
            }
        },
        {
            "target": "HKCU_Run",
            "value_name": "TestPowerShell",
            "change_type": "ADDED",
            "old_value": None,
            "new_value": {
                "value_name": "TestPowerShell",
                "value_data": (
                    "powershell.exe -EncodedCommand ABC123"
                ),
                "value_type": "REG_SZ"
            }
        }
    ]


def test_suspicious_changes_identified():

    alerts = analyze_changes(get_test_changes())

    assert len(alerts) == 3


def test_winlogon_shell_critical_detection():

    alerts = analyze_changes(get_test_changes())

    shell_alert = next(
        alert for alert in alerts
        if alert["value_name"] == "Shell"
    )

    assert shell_alert["risk_level"] == "CRITICAL"


def test_suspicious_directory_detection():

    alerts = analyze_changes(get_test_changes())

    startup_alert = next(
        alert for alert in alerts
        if alert["value_name"] == "WindowsUpdate"
    )

    assert startup_alert["risk_level"] == "HIGH"


def test_encoded_powershell_detection():

    alerts = analyze_changes(get_test_changes())

    powershell_alert = next(
        alert for alert in alerts
        if alert["value_name"] == "TestPowerShell"
    )

    assert powershell_alert["risk_level"] == "HIGH"
