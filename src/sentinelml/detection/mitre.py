"""Contextual ATT&CK hypotheses for alert triage."""

TECHNIQUES = {
    "brute_force": ("T1110", "Brute Force", "Credential Access"),
    "password_spray": ("T1110.003", "Password Spraying", "Credential Access"),
    "credential_stuffing": ("T1110.004", "Credential Stuffing", "Credential Access"),
    "request_burst": ("T1595", "Active Scanning", "Reconnaissance"),
    "directory_enum": ("T1595.003", "Wordlist Scanning", "Reconnaissance"),
    "sensitive_path": ("T1595.003", "Wordlist Scanning", "Reconnaissance"),
    "sqli_probe": ("T1190", "Exploit Public-Facing Application", "Initial Access"),
    "xss_probe": ("T1190", "Exploit Public-Facing Application", "Initial Access"),
    "off_hours": ("T1078", "Valid Accounts", "Initial Access"),
    "ml_http": ("T1595", "Active Scanning", "Reconnaissance"),
    "ml_auth_failure": ("T1110", "Brute Force", "Credential Access"),
    "ml_auth_success": ("T1078", "Valid Accounts", "Initial Access"),
}


def technique(kind: str) -> dict[str, str]:
    """Return a triage hypothesis, selected tactic and canonical reference."""
    code, name, tactic = TECHNIQUES[kind]
    return {
        "technique": code,
        "technique_name": name,
        "tactic": tactic,
        "link": "https://attack.mitre.org/techniques/" + code.replace(".", "/") + "/",
    }
