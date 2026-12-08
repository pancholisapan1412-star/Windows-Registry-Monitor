
from modules.change_detector import compare_registry_values


def test_added_value_detection():

    baseline = {
        "HKCU_Run": {
            "values": []
        }
    }

    current = {
        "HKCU_Run": {
            "values": [
                {
                    "value_name": "NewApp",
                    "value_data": "NewApp.exe",
                    "value_type": "REG_SZ"
                }
            ]
        }
    }

    changes = compare_registry_values(baseline, current)

    assert len(changes) == 1
    assert changes[0]["change_type"] == "ADDED"


def test_modified_value_detection():

    baseline = {
        "HKCU_Run": {
            "values": [
                {
                    "value_name": "Steam",
                    "value_data": "Steam.exe",
                    "value_type": "REG_SZ"
                }
            ]
        }
    }

    current = {
        "HKCU_Run": {
            "values": [
                {
                    "value_name": "Steam",
                    "value_data": "Steam_New.exe",
                    "value_type": "REG_SZ"
                }
            ]
        }
    }

    changes = compare_registry_values(baseline, current)

    assert len(changes) == 1
    assert changes[0]["change_type"] == "MODIFIED"


def test_deleted_value_detection():

    baseline = {
        "HKCU_Run": {
            "values": [
                {
                    "value_name": "OldApp",
                    "value_data": "OldApp.exe",
                    "value_type": "REG_SZ"
                }
            ]
        }
    }

    current = {
        "HKCU_Run": {
            "values": []
        }
    }

    changes = compare_registry_values(baseline, current)

    assert len(changes) == 1
    assert changes[0]["change_type"] == "DELETED"


def test_multiple_registry_changes():

    baseline = {
        "HKCU_Run": {
            "values": [
                {
                    "value_name": "Discord",
                    "value_data": "Discord.exe",
                    "value_type": "REG_SZ"
                },
                {
                    "value_name": "Steam",
                    "value_data": "Steam.exe",
                    "value_type": "REG_SZ"
                },
                {
                    "value_name": "OldApp",
                    "value_data": "OldApp.exe",
                    "value_type": "REG_SZ"
                }
            ]
        }
    }

    current = {
        "HKCU_Run": {
            "values": [
                {
                    "value_name": "Discord",
                    "value_data": "Discord.exe",
                    "value_type": "REG_SZ"
                },
                {
                    "value_name": "Steam",
                    "value_data": "Steam_New.exe",
                    "value_type": "REG_SZ"
                },
                {
                    "value_name": "NewApp",
                    "value_data": "NewApp.exe",
                    "value_type": "REG_SZ"
                }
            ]
        }
    }

    changes = compare_registry_values(baseline, current)

    detected_types = {
        change["change_type"] for change in changes
    }

    assert "ADDED" in detected_types
    assert "MODIFIED" in detected_types
    assert "DELETED" in detected_types
    assert len(changes) == 3
