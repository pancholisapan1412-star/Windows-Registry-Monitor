
import time

from modules.registry_scanner import scan_all_registry
from modules.change_detector import (
    load_baseline,
    compare_registry_values
)
from modules.suspicious_detector import (
    analyze_changes,
    print_alerts
)
from modules.alert_manager import (
    save_alerts,
    log_scan_summary,
    log_error
)
from modules.pdf_report import generate_pdf_report


def convert_to_target_map(snapshot):
    """Convert registry snapshot into a dictionary."""

    if isinstance(snapshot, dict):
        targets = snapshot.get("targets", [])
    else:
        targets = snapshot

    return {
        target["name"]: target
        for target in targets
    }


def run_monitoring(interval_seconds=10, max_cycles=3):

    print("\n===================================")
    print(" CONTINUOUS REGISTRY MONITOR")
    print("===================================")

    session_alerts = []
    total_session_changes = 0

    try:
        # Load original baseline
        baseline = load_baseline()

        previous_snapshot = convert_to_target_map(
            baseline["registry_data"]
        )

        cycle = 0

        while max_cycles is None or cycle < max_cycles:

            cycle += 1

            print(f"\n\n========== SCAN {cycle} ==========")
            print("Scanning Windows Registry...")

            # Scan current registry
            current_data = scan_all_registry()

            current_snapshot = convert_to_target_map(
                current_data
            )

            # Detect changes
            changes = compare_registry_values(
                previous_snapshot,
                current_snapshot
            )

            # Analyze suspicious activity
            alerts = analyze_changes(changes)

            print("\n========== SCAN RESULTS ==========")
            print("Total changes:", len(changes))
            print("Suspicious alerts:", len(alerts))

            # Display alerts
            print_alerts(alerts)

            # Collect session results
            total_session_changes += len(changes)
            session_alerts.extend(alerts)

            # Save alerts and scan summary
            save_alerts(alerts)

            log_scan_summary(
                len(changes),
                len(alerts)
            )

            # Update previous snapshot
            previous_snapshot = current_snapshot

            if max_cycles is None or cycle < max_cycles:

                print(
                    f"\nNext scan in {interval_seconds} seconds..."
                )

                time.sleep(interval_seconds)

    except KeyboardInterrupt:
        print("\nMonitoring stopped by user.")

    except Exception as error:
        log_error(str(error))
        print("\nMonitoring stopped because of an error.")

    finally:
        print("\nMonitoring session completed.")

        print("\nGenerating PDF security report...")

        try:
            report_path = generate_pdf_report(
                alerts=session_alerts,
                total_changes=total_session_changes
            )

            print("\nPDF report generated successfully!")
            print("Report location:", report_path)

        except Exception as error:
            log_error(str(error))
            print("PDF report generation failed:", error)


if __name__ == "__main__":
    run_monitoring(interval_seconds=10, max_cycles=3)
