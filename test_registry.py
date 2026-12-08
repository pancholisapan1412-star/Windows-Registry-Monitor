import winreg

try:
    key = winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Software"
    )

    print("Windows Registry access: SUCCESS")
    print("Registry monitoring environment is ready!")

    winreg.CloseKey(key)

except Exception as e:
    print("Registry access failed:", e)