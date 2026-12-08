
import json
import hashlib
from pathlib import Path
from datetime import datetime

from modules.registry_scanner import scan_all_registry


# ==========================================
# PROJECT PATHS
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data"

BASELINE_FILE = DATA_DIR / "baseline.json"


# ==========================================
# GENERATE SHA-256 HASH
# ==========================================

def generate_hash(data):

    serialized_data = json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False
    )

    return hashlib.sha256(
        serialized_data.encode("utf-8")
    ).hexdigest()


# ==========================================
# CREATE REGISTRY BASELINE
# ==========================================

def create_baseline():

    print("\n===== BASELINE CREATION STARTED =====")

    # Create data directory if it does not exist
    DATA_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    # Scan configured registry keys
    snapshot = scan_all_registry()

    # Generate integrity hash
    integrity_hash = generate_hash(
        snapshot["targets"]
    )

    # Prepare baseline information
    baseline = {

        "project": "Windows Registry Monitoring System",

        "baseline_created": datetime.now().isoformat(
            timespec="seconds"
        ),

        "algorithm": "SHA-256",

        "integrity_hash": integrity_hash,

        "total_targets": len(snapshot["targets"]),

        "registry_data": snapshot["targets"]

    }

    # Save baseline as JSON
    with open(
        BASELINE_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            baseline,
            file,
            indent=4,
            ensure_ascii=False
        )

    print("\n===== BASELINE CREATED SUCCESSFULLY =====")

    print("File location:", BASELINE_FILE)

    print("Total targets:", baseline["total_targets"])

    print("SHA-256:", integrity_hash)

    return baseline


# ==========================================
# MAIN EXECUTION
# ==========================================

if __name__ == "__main__":

    create_baseline()
