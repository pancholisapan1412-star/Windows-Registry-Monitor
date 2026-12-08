
import json
import sys
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent.parent

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from modules.registry_scanner import scan_all_registry

DATA_DIR = BASE_DIR / "data"
BASELINE_FILE = DATA_DIR / "baseline.json"


def load_baseline():
    """Load previously saved registry baseline."""

    if not BASELINE_FILE.exists():
        raise FileNotFoundError(
            "Baseline not found. Create a baseline first."
        )

    with open(BASELINE_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def compare_registry_values(baseline, current):
    """Compare registry values and identify changes."""

    changes = []

    for target_name, current_target in current.items():

        baseline_target = baseline.get(target_name)

        # Skip targets that were not available in the baseline.
        if baseline_target is None:
            continue

        old_values = {
            item["value_name"]: item
            for item in baseline_target.get("values", [])
        }

        new_values = {
            item["value_name"]: item
            for item in current_target.get("values", [])
        }

        # Detect added and modified values.
        for value_name, new_item in new_values.items():

            if value_name not in old_values:
                changes.append({
                    "target": target_name,
                    "value_name": value_name,
                    "change_type": "ADDED",
                    "old_value": None,
                    "new_value": new_item
                })

            elif old_values[value_name] != new_item:
                changes.append({
                    "target": target_name,
                    "value_name": value_name,
                    "change_type": "MODIFIED",
                    "old_value": old_values[value_name],
                    "new_value": new_item
                })

        # Detect deleted values.
        for value_name, old_item in old_values.items():

            if value_name not in new_values:
                changes.append({
                    "target": target_name,
                    "value_name": value_name,
                    "change_type": "DELETED",
                    "old_value": old_item,
                    "new_value": None
                })

    return changes


def detect_changes():
    print("\n===== REGISTRY CHANGE DETECTION STARTED =====")

    baseline_data = load_baseline()

    baseline = {
        target["name"]: target
        for target in baseline_data["registry_data"]
    }

    current_snapshot = scan_all_registry()

    current = {
        target["name"]: target
        for target in current_snapshot["targets"]
    }

    changes = compare_registry_values(baseline, current)

    print("\n===== CHANGE DETECTION RESULTS =====")

    if not changes:
        print("No registry value changes detected.")

    for change in changes:
        print(f"\nChange: {change['change_type']}")
        print(f"Target: {change['target']}")
        print(f"Value name: {change['value_name']}")

        if change["change_type"] in ("MODIFIED", "DELETED"):
            print(f"Old value: {change['old_value']}")

        if change["change_type"] in ("ADDED", "MODIFIED"):
            print(f"New value: {change['new_value']}")

    print("\nTotal changes detected:", len(changes))
    print("\n===== CHANGE DETECTION COMPLETED =====")

    return changes


if __name__ == "__main__":
    detect_changes()
