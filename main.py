from modules.change_detector import detect_changes
from modules.suspicious_detector import analyze_changes, print_alerts


def main():

    print("\n===================================")
    print(" WINDOWS REGISTRY MONITORING SYSTEM")
    print("===================================")

    # Step 1: Detect registry changes
    print("\n[1] Starting registry change detection...")

    changes = detect_changes()

    # Step 2: Analyze suspicious activity
    print("\n[2] Analyzing suspicious registry activity...")

    alerts = analyze_changes(changes)

    # Step 3: Display security alerts
    print("\n[3] Generating security alerts...")

    print_alerts(alerts)

    # Step 4: Final summary
    print("\n===================================")
    print(" MONITORING SUMMARY")
    print("===================================")

    print("Total registry changes:", len(changes))
    print("Suspicious alerts:", len(alerts))

    if alerts:
        print("Status: INVESTIGATION REQUIRED")
    else:
        print("Status: NO SUSPICIOUS CHANGES DETECTED")

    print("\nMonitoring pipeline completed.")


if __name__ == "__main__":
    main()