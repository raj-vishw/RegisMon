import winreg
SUSPICIOUS_RULES = [
    # === DEFENSE BYPASSING ===
    {
        "name": "Windows Defender Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Policies\Microsoft\Windows Defender",
        "value": "DisableAntiSpyware",
        "bad_value": 1
    },
    {
        "name": "Defender Real-Time Protection Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Policies\Microsoft\Windows Defender",
        "value": "DisableRealtimeMonitoring",
        "bad_value": 1
    },
    {
        "name": "Defender Real-Time Protection Disabled (Alt)",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Policies\Microsoft\Windows Defender\Real-Time Protection",
        "value": "DisableRealtimeMonitoring",
        "bad_value": 1
    },
    {
        "name": "Defender Behavior Monitor Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Policies\Microsoft\Windows Defender\Real-Time Protection",
        "value": "DisableBehaviorMonitoring",
        "bad_value": 1
    },
    {
        "name": "Defender Scan On Access Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Policies\Microsoft\Windows Defender\Real-Time Protection",
        "value": "DisableScanOnRealtimeEnable",
        "bad_value": 1
    },
    {
        "name": "UAC Completely Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
        "value": "EnableLUA",
        "bad_value": 0
    },
    {
        "name": "UAC Consent Prompt Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
        "value": "ConsentPromptBehaviorAdmin",
        "bad_value": 0
    },
    {
        "name": "UAC Admin Approval Mode Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
        "value": "EnableVirtualization",
        "bad_value": 0
    },
    {
        "name": "Windows Firewall Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Policies\Microsoft\WindowsFirewall\DomainProfile",
        "value": "EnableFirewall",
        "bad_value": 0
    },
    {
        "name": "Windows Firewall Private Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Policies\Microsoft\WindowsFirewall\StandardProfile",
        "value": "EnableFirewall",
        "bad_value": 0
    },
    {
        "name": "Windows Firewall Public Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Policies\Microsoft\WindowsFirewall\PublicProfile",
        "value": "EnableFirewall",
        "bad_value": 0
    },

    # === PERSISTENCE MECHANISMS ===
    {
        "name": "Suspicious Run Key - Recent Creation",
        "root": winreg.HKEY_CURRENT_USER,
        "path": r"Software\Microsoft\Windows\CurrentVersion\Run",
        "check": "enumerate_values",  # Custom check for recent entries
        "suspicious_threshold_hours": 24
    },
    {
        "name": "RunOnce Key Abuse",
        "root": winreg.HKEY_CURRENT_USER,
        "path": r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "check": "enumerate_values"
    },
    {
        "name": "Run Key - Suspicious Paths",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows\CurrentVersion\Run",
        "suspicious_paths": [r"%AppData%", r"%Temp%", r"%UserProfile%\\AppData"]
    },
    {
        "name": "UserInit Malicious Entry",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "value": "Userinit",
        "suspicious_suffix": ","
    },
    {
        "name": "Shell Malicious Override",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "value": "Shell",
        "suspicious_value": lambda x: x != "explorer.exe"
    },
    {
        "name": "AppInit DLLs Enabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
        "value": "LoadAppInit_DLLs",
        "bad_value": 1
    },
    {
        "name": "AppInit DLLs Suspicious Path",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
        "value": "AppInit_DLLs",
        "suspicious_paths": [r"%AppData%", r"%Temp%"]
    },
    {
        "name": "Winlogon Notify Backdoor",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify",
        "check": "key_exists"
    },

    # === LATERAL MOVEMENT & CREDENTIAL ACCESS ===
    {
        "name": "WMI Persistence Event Consumer",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\WBEM\CIMOM\Active",
        "check": "enumerate_subkeys"
    },
    {
        "name": "AutoLogon Credentials Exposed",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "value": "DefaultPassword",
        "check": "value_exists"
    },
    {
        "name": "RDP AutoLogon Enabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "value": "AutoAdminLogon",
        "bad_value": 1
    },
    {
        "name": "Credential Manager Cached Credentials",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Cryptography",
        "value": "MachineGuid",
        "check": "cross_reference_dpapi"
    },

    # === EXECUTION POLICY BYPASS ===
    {
        "name": "PowerShell ExecutionPolicy Unrestricted",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
        "value": "ExecutionPolicy",
        "bad_value": "Unrestricted"
    },
    {
        "name": "PowerShell Remote Execution Enabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Policies\Microsoft\PowerShell",
        "value": "EnableScripts",
        "bad_value": 1
    },
    {
        "name": "BITS Jobs Suspicious",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows\CurrentVersion\Bits",
        "check": "enumerate_subkeys"
    },

    # === NETWORK & C2 INDICATORS ===
    {
        "name": "Proxy Bypass Suspicious Domains",
        "root": winreg.HKEY_CURRENT_USER,
        "path": r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "value": "ProxyOverride",
        "suspicious_domains": [".ru", ".cn", ".top", ".xyz"]
    },
    {
        "name": "Suspicious Hosted Services",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"System\CurrentControlSet\Services",
        "suspicious_services": ["svchost32", "ntdllhost"]
    },

    # === FILELESS MALWARE INDICATORS ===
    {
        "name": "Suspicious Scheduled Tasks Trigger",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache",
        "check": "enumerate_subkeys"
    },
    {
        "name": "COM Hijacking Suspicious CLSID",
        "root": winreg.HKEY_CLASSES_ROOT,
        "path": r"CLSID",
        "suspicious_paths": [r"%AppData%", r"%Temp%"]
    },

    # === BOOT & STARTUP MODIFICATIONS ===
    {
        "name": "BootExecute Suspicious Driver",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"System\CurrentControlSet\Control\Session Manager",
        "value": "BootExecute",
        "suspicious_entries": ["malldr", "susldr"]
    },
    {
        "name": "SafeDLLSearchMode Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"System\CurrentControlSet\Control\Session Manager",
        "value": "SafeDllSearchMode",
        "bad_value": 0
    },

    # === AMSI & ETW BYPASS ===
    {
        "name": "AMSI Provider Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Classes\CLSID\{278C491E-...}",
        "value": "InprocServer32",
        "bad_value": ""
    },
    {
        "name": "ETW Provider ChannelMerge Disabled",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Policies\Microsoft\Windows\System",
        "value": "PublishUserActivity",
        "bad_value": 0
    },

    # === RECENT FILE & USB ACTIVITY ===
    {
        "name": "Suspicious RecentDocs",
        "root": winreg.HKEY_CURRENT_USER,
        "path": r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
        "check": "enumerate_subkeys"
    },
    {
        "name": "USBSTOR Recent Activity",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"System\CurrentControlSet\Enum\USBSTOR",
        "check": "recent_activity"
    },

    # === BROWSER & DOWNLOAD HISTORY ===
    {
        "name": "Chrome Suspicious Extensions",
        "root": winreg.HKEY_LOCAL_MACHINE,
        "path": r"Software\Google\Chrome\Extensions",
        "suspicious_extensions": ["malicious-guid-here"]
    },
    {
        "name": "Downloads Folder Suspicious Executables",
        "root": winreg.HKEY_CURRENT_USER,
        "path": r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSaveMRU",
        "suspicious_extensions": [".exe", ".scr", ".bat", ".ps1"]
    }
]