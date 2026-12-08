
import re


# Registry targets that require security monitoring
AUTORUN_TARGETS = {
    "HKCU_Run",
    "HKCU_RunOnce",
    "HKLM_Run",
    "HKLM_RunOnce"
}

# Commonly abused executable or script locations
SUSPICIOUS_PATHS = [
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\downloads\\"
]

# Tools frequently used in legitimate administration
# as well as malicious activity
SUSPICIOUS_COMMANDS = [
    "powershell",
    "cmd.exe",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32"
]

# Command-line patterns that deserve investigation
SUSPICIOUS_ARGUMENTS = [
    "-encodedcommand",
    "-enc ",
    "-windowstyle hidden",
    "-executionpolicy bypass",
    "downloadstring",
    "frombase64string"
]


def get_change_data(change):
    """Get the old or new registry value."""

    if change["change_type"] in ("ADDED", "MODIFIED"):
        return change.get("new_value") or {}

    return change.get("old_value") or {}


def analyze_change(change):
    """Analyze one registry change and assign a risk level."""

    target = change.get("target", "")
    change_type = change.get("change_type", "")
    value_name = change.get("value_name", "")

    value_data = get_change_data(change).get("value_data", "")

    if isinstance(value_data, (dict, list)):
        value_data = str(value_data)

    value_text = str(value_data).lower()
    value_name_lower = value_name.lower()

    reasons = []
    risk_level = "LOW"

    def raise_risk(level):
        nonlocal risk_level

        priority = {
            "LOW": 1,
            "MEDIUM": 2,
            "HIGH": 3,
            "CRITICAL": 4
        }

        if priority[level] > priority[risk_level]:
            risk_level = level

    # Rule 1: Winlogon security-sensitive values
    if target == "Windows_Winlogon":

        if value_name_lower in ("shell", "userinit"):
            raise_risk("CRITICAL")
            reasons.append(
                "Security-sensitive Winlogon value changed."
            )
        else:
            raise_risk("MEDIUM")
            reasons.append(
                "A Windows Winlogon registry value changed."
            )

    # Rule 2: Windows Defender policy changes
    if target == "Windows_Defender":
        raise_risk("HIGH")
        reasons.append(
            "Windows Defender policy registry value changed."
        )

        sensitive_defender_values = [
            "disablerealtimemonitoring",
            "disableantispyware",
            "disableregistry",
            "disablebehavior"
        ]

        if any(item in value_name_lower
               for item in sensitive_defender_values):
            raise_risk("CRITICAL")
            reasons.append(
                "The value name may relate to disabling Defender protection."
            )

    # Rule 3: Autorun registry changes
    if target in AUTORUN_TARGETS:

        if change_type in ("ADDED", "MODIFIED"):
            raise_risk("MEDIUM")
            reasons.append(
                "A Windows startup registry entry was added or modified."
            )

    # Rule 4: Suspicious executable locations
    if any(path in value_text for path in SUSPICIOUS_PATHS):
        raise_risk("HIGH")
        reasons.append(
            "Executable or command references a commonly abused writable directory."
        )

    # Rule 5: Suspicious command-line tools
    if any(command in value_text
           for command in SUSPICIOUS_COMMANDS):
        raise_risk("HIGH")
        reasons.append(
            "Registry value references a command-line or script execution tool."
        )

    # Rule 6: Suspicious command-line arguments
    if any(argument in value_text
           for argument in SUSPICIOUS_ARGUMENTS):
        raise_risk("HIGH")
        reasons.append(
            "Potentially suspicious command-line arguments detected."
        )

    # Rule 7: Obfuscated or encoded PowerShell patterns
    if re.search(r"powershell.{0,100}-(?:enc|encodedcommand)\b",
                 value_text):
        raise_risk("HIGH")
        reasons.append(
            "Possible encoded PowerShell command detected."
        )

    if not reasons:
        reasons.append(
            "No specific suspicious rule matched this registry change."
        )

    recommendations = {
        "LOW": "Review the registry change during routine monitoring.",
        "MEDIUM": "Verify the application and confirm whether the change was expected.",
        "HIGH": "Investigate the executable path, command line and related process activity.",
        "CRITICAL": "Prioritize investigation and correlate with endpoint security logs."
    }

    return {
        "target": target,
        "value_name": value_name,
        "change_type": change_type,
        "value_data": value_data,
        "risk_level": risk_level,
        "reasons": reasons,
        "recommended_action": recommendations[risk_level]
    }


def analyze_changes(changes):
    """Analyze a list of registry changes."""

    alerts = []

    for change in changes:
        alert = analyze_change(change)

        # Only return changes that matched a security rule.
        if alert["risk_level"] != "LOW":
            alerts.append(alert)

    return alerts


def print_alerts(alerts):
    """Display suspicious registry activity."""

    print("\n===== SUSPICIOUS ACTIVITY ANALYSIS =====")

    if not alerts:
        print("No suspicious registry activity detected.")
        return

    for alert in alerts:
        print("\n-----------------------------------")
        print("Target:", alert["target"])
        print("Value:", alert["value_name"])
        print("Change:", alert["change_type"])
        print("Risk:", alert["risk_level"])
        print("Data:", alert["value_data"])

        for reason in alert["reasons"]:
            print("Reason:", reason)

        print("Recommended action:",
              alert["recommended_action"])

    print("\nTotal suspicious alerts:", len(alerts))


if __name__ == "__main__":
    print("Suspicious Registry Detector module loaded.")
    print("Ready to analyze registry changes.")
