# Couverture MITRE ATT&CK

Généré par `dac coverage` à partir des tags des règles. Ne pas éditer à la main.

**22 règles** couvrent **18 techniques** ATT&CK.

| Tactique | Technique | Nom | Règles |
| --- | --- | --- | --- |
| Reconnaissance | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Active Scanning: Vulnerability Scanning | Scanner de vulnérabilités identifié par son User-Agent |
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application | Injection SQL dans l'URL<br>Tentative Log4Shell (lookup JNDI) dans une requête web<br>Trace d'un lookup JNDI déjà substitué par Log4j<br>Traversée de répertoires ou inclusion de fichier local |
| Execution | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | Command and Scripting Interpreter: Unix Shell | Reverse shell bash via /dev/tcp ou /dev/udp<br>Reverse shell lancé avec netcat, ncat ou socat<br>Script téléchargé et exécuté directement (curl \| sh) |
| Execution | [T1059.006](https://attack.mitre.org/techniques/T1059/006/) | Command and Scripting Interpreter: Python | Stabilisation d'un shell avec pty.spawn |
| Persistence | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | Scheduled Task/Job: Cron | Fichier cron créé ou modifié<br>Tâche cron ajoutée en ligne de commande |
| Persistence | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | Account Manipulation: SSH Authorized Keys | Modification d'un fichier authorized_keys |
| Persistence | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Create Account: Local Account | Création d'un compte local |
| Persistence | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | Server Software Component: Web Shell | Commande système passée à un webshell |
| Persistence | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) | Boot or Logon Autostart Execution: Kernel Modules | Chargement manuel d'un module noyau |
| Privilege Escalation | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) | Abuse Elevation Control Mechanism: Setuid and Setgid | Bit SUID posé sur un fichier |
| Privilege Escalation | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Modification de la configuration sudo |
| Defense Evasion | [T1027](https://attack.mitre.org/techniques/T1027/) | Obfuscated Files or Information | Commande encodée en base64 puis exécutée |
| Defense Evasion | [T1070.003](https://attack.mitre.org/techniques/T1070/003/) | Indicator Removal: Clear Command History | Effacement de l'historique du shell |
| Defense Evasion | [T1140](https://attack.mitre.org/techniques/T1140/) | Deobfuscate/Decode Files or Information | Commande encodée en base64 puis exécutée |
| Credential Access | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | Brute force SSH depuis une même adresse<br>Échec d'authentification SSH |
| Discovery | [T1083](https://attack.mitre.org/techniques/T1083/) | File and Directory Discovery | Recherche de binaires SUID |
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol | Reverse shell lancé avec netcat, ncat ou socat |
| Command and Control | [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | Script téléchargé et exécuté directement (curl \| sh) |
