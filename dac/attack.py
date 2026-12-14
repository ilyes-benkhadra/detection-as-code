"""Noms et tactique principale des techniques MITRE ATT&CK utilisées par les règles.

Une technique peut appartenir à plusieurs tactiques ; on retient la plus parlante pour
le tableau de couverture. Source : https://attack.mitre.org (Enterprise).
"""

TACTIC_ORDER = [
    "Reconnaissance",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Command and Control",
]

TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1595.002": ("Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Execution"),
    "T1059.006": ("Command and Scripting Interpreter: Python", "Execution"),
    "T1053.003": ("Scheduled Task/Job: Cron", "Persistence"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "Persistence"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1505.003": ("Server Software Component: Web Shell", "Persistence"),
    "T1547.006": ("Boot or Logon Autostart Execution: Kernel Modules", "Persistence"),
    "T1548.001": ("Abuse Elevation Control Mechanism: Setuid and Setgid",
                  "Privilege Escalation"),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
                  "Privilege Escalation"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1070.003": ("Indicator Removal: Clear Command History", "Defense Evasion"),
    "T1140": ("Deobfuscate/Decode Files or Information", "Defense Evasion"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1095": ("Non-Application Layer Protocol", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
}
