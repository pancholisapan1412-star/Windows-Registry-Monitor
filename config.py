
import winreg

# Registry paths selected for security monitoring

REGISTRY_TARGETS = [

    # Autorun Monitoring - Current User
    {
        "name": "HKCU_Run",
        "hive": winreg.HKEY_CURRENT_USER,
        "path": r"Software\Microsoft\Windows\CurrentVersion\Run",
        "category": "Autorun",
        "severity": "HIGH"
    },
    {
        "name": "HKCU_RunOnce",
        "hive": winreg.HKEY_CURRENT_USER,
        "path": r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "category": "Autorun",
        "severity": "HIGH"
    },

    # Autorun Monitoring - Local Machine
    {
        "name": "HKLM_Run",
        "hive": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows\CurrentVersion\Run",
        "category": "Autorun",
        "severity": "HIGH"
    },
    {
        "name": "HKLM_RunOnce",
        "hive": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "category": "Autorun",
        "severity": "HIGH"
    },

    # Windows Defender Policy
    {
        "name": "Windows_Defender",
        "hive": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Policies\Microsoft\Windows Defender",
        "category": "Security",
        "severity": "CRITICAL"
    },

    # Windows Firewall Policy
    {
        "name": "Windows_Firewall",
        "hive": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Policies\Microsoft\WindowsFirewall",
        "category": "Security",
        "severity": "HIGH"
    },

    # Windows Logon Configuration
    {
        "name": "Windows_Winlogon",
        "hive": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "category": "System",
        "severity": "CRITICAL"
    },

    # Registry Editor Restriction
    {
        "name": "Registry_Restriction",
        "hive": winreg.HKEY_CURRENT_USER,
        "path": r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
        "category": "Security",
        "severity": "HIGH"
    }
]
