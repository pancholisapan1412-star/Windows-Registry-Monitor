
from modules.monitor import convert_to_target_map
from modules.change_detector import compare_registry_values


def test_monitor_detects_new_registry_value():

    previous_snapshot = {
        "targets": [
            {
                "name": "HKCU_Run",
                "values": []
            }
        ]
    }

    current_snapshot = {
        "targets": [
            {
                "name": "HKCU_Run",
                "values": [
                    {
                        "value_name": "TestApp",
                        "value_data": "C:\\Users\\Public\\test.exe",
                        "value_type": "REG_SZ"
                    }
                ]
            }
        ]
    }

    previous = convert_to_target_map(previous_snapshot)
    current = convert_to_target_map(current_snapshot)

    changes = compare_registry_values(previous, current)

    assert len(changes) == 1
    assert changes[0]["change_type"] == "ADDED"
    assert changes[0]["value_name"] == "TestApp"

    print("PASS: New registry value detected!")


def test_monitor_detects_modified_registry_value():

    previous_snapshot = {
        "targets": [
            {
                "name": "HKCU_Run",
                "values": [
                    {
                        "value_name": "TestApp",
                        "value_data": "C:\\Program Files\\test.exe",
                        "value_type": "REG_SZ"
                    }
                ]
            }
        ]
    }

    current_snapshot = {
        "targets": [
            {
                "name": "HKCU_Run",
                "values": [
                    {
                        "value_name": "TestApp",
                        "value_data": "C:\\Users\\Public\\test.exe",
                        "value_type": "REG_SZ"
                    }
                ]
            }
        ]
    }

    previous = convert_to_target_map(previous_snapshot)
    current = convert_to_target_map(current_snapshot)

    changes = compare_registry_values(previous, current)

    assert len(changes) == 1
    assert changes[0]["change_type"] == "MODIFIED"

    print("PASS: Modified registry value detected!")


def test_monitor_detects_deleted_registry_value():

    previous_snapshot = {
        "targets": [
            {
                "name": "HKCU_Run",
                "values": [
                    {
                        "value_name": "TestApp",
                        "value_data": "C:\\Program Files\\test.exe",
                        "value_type": "REG_SZ"
                    }
                ]
            }
        ]
    }

    current_snapshot = {
        "targets": [
            {
                "name": "HKCU_Run",
                "values": []
            }
        ]
    }

    previous = convert_to_target_map(previous_snapshot)
    current = convert_to_target_map(current_snapshot)

    changes = compare_registry_values(previous, current)

    assert len(changes) == 1
    assert changes[0]["change_type"] == "DELETED"

    print("PASS: Deleted registry value detected!")


if __name__ == "__main__":

    test_monitor_detects_new_registry_value()

    test_monitor_detects_modified_registry_value()

    test_monitor_detects_deleted_registry_value()

    print("\nAll monitoring tests passed!")
