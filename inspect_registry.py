
import winreg
from config import REGISTRY_TARGETS

print("\n===== WINDOWS REGISTRY INSPECTION =====\n")

for target in REGISTRY_TARGETS:

    name = target["name"]
    hive = target["hive"]
    path = target["path"]

    try:
        with winreg.OpenKey(
            hive,
            path,
            0,
            winreg.KEY_READ
        ) as key:

            value_count = winreg.QueryInfoKey(key)[1]

            print(f"[FOUND] {name}")
            print(f"Path: {path}")
            print(f"Values found: {value_count}")
            print("-" * 50)

    except FileNotFoundError:
        print(f"[NOT FOUND] {name}")
        print(f"Path: {path}")
        print("-" * 50)

    except PermissionError:
        print(f"[ACCESS DENIED] {name}")
        print("-" * 50)

    except OSError as error:
        print(f"[ERROR] {name}: {error}")
        print("-" * 50)

print("\n===== INSPECTION COMPLETED =====")
