# ATT&CK mapping

Each row links a signal to one plausible analyst hypothesis. Authentication records omit password values. A successful login, suspicious URL or statistical outlier alone cannot establish malicious intent. ML mappings use the dominant protocol and observed authentication outcome.

| Signal | Tactic | Technique |
|---|---|---|
| brute_force | Credential Access | [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) |
| password_spray | Credential Access | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) |
| credential_stuffing | Credential Access | [T1110.004 Credential Stuffing](https://attack.mitre.org/techniques/T1110/004/) |
| request_burst | Reconnaissance | [T1595 Active Scanning](https://attack.mitre.org/techniques/T1595/) |
| directory_enum | Reconnaissance | [T1595.003 Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/) |
| sensitive_path | Reconnaissance | [T1595.003 Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/) |
| sqli_probe | Initial Access | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| xss_probe | Initial Access | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| off_hours | Initial Access | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| ml_http | Reconnaissance | [T1595 Active Scanning](https://attack.mitre.org/techniques/T1595/) |
| ml_auth_failure | Credential Access | [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) |
| ml_auth_success | Initial Access | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
