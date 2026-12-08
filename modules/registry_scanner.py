
import winreg
import sys
from pathlib import Path
from datetime import datetime


# ==========================================
# PROJECT DIRECTORY CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from config import REGISTRY_TARGETS


# ==========================================
# NORMALIZE REGISTRY VALUES
# ==========================================

def normalize_value(value):

    if isinstance(value, bytes):
        return value.hex()

    if isinstance(value, tuple):
        return list(value)

    return value


# ==========================================
# IDENTIFY REGISTRY VALUE TYPES
# ==========================================

def get_value_type(value_type):

    types = {
        winreg.REG_SZ: "REG_SZ",
        winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ",
        winreg.REG_BINARY: "REG_BINARY",
        winreg.REG_DWORD: "REG_DWORD",
        winreg.REG_MULTI_SZ: "REG_MULTI_SZ",
        winreg.REG_QWORD: "REG_QWORD",
        winreg.REG_NONE: "REG_NONE"
    }

    return types.get(value_type, f"UNKNOWN_{value_type}")


# ==========================================
# SCAN ONE REGISTRY TARGET
# ==========================================

def scan_registry_target(target):

    name = target["name"]
    hive = target["hive"]
    path = target["path"]

    result = {
        "name": name,
        "path": path,
        "category": target["category"],
        "severity": target["severity"],
        "status": "UNKNOWN",
        "subkey_count": 0,
        "value_count": 0,
        "values": []
    }

    try:

        access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY

        with winreg.OpenKey(
            hive,
            path,
            0,
            access
        ) as key:

            subkeys, value_count, last_write = (
                winreg.QueryInfoKey(key)
            )

            result["status"] = "FOUND"
            result["subkey_count"] = subkeys
            result["value_count"] = value_count

            for index in range(value_count):

                value_name, value_data, value_type = (
                    winreg.EnumValue(key, index)
                )

                result["values"].append({

                    "value_name": value_name,

                    "value_data": normalize_value(
                        value_data
                    ),

                    "value_type": get_value_type(
                        value_type
                    )

                })

    except FileNotFoundError:

        result["status"] = "NOT_FOUND"

    except PermissionError:

        result["status"] = "ACCESS_DENIED"

    except OSError as error:

        result["status"] = "ERROR"
        result["error"] = str(error)

    return result


# ==========================================
# SCAN ALL CONFIGURED REGISTRY TARGETS
# ==========================================

def scan_all_registry():

    print("\n===== REGISTRY SCANNER STARTED =====")

    snapshot = {
        "scan_time": datetime.now().isoformat(
            timespec="seconds"
        ),
        "targets": []
    }

    for target in REGISTRY_TARGETS:

        print(f"\nScanning: {target['name']}")

        result = scan_registry_target(target)

        snapshot["targets"].append(result)

        print(f"Status: {result['status']}")

        print(f"Subkeys found: {result['subkey_count']}")

        print(f"Values collected: {result['value_count']}")

        if result["status"] == "ERROR":
            print(f"Error: {result.get('error')}")

        for item in result["values"]:

            print(
                f"  {item['value_name']} "
                f"= {item['value_data']} "
                f"({item['value_type']})"
            )

    print("\n===== REGISTRY SCANNER COMPLETED =====")

    print(
        "\nTotal registry targets scanned:",
        len(snapshot["targets"])
    )

    return snapshot


# ==========================================
# MAIN EXECUTION
# ==========================================

if __name__ == "__main__":

    registry_data = scan_all_registry()

