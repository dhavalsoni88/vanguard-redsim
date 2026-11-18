"""
Mitigation knowledge base — the deterministic backbone of the "how was it
exploited, and how do I stop it" analysis.

Per ATT&CK technique it records: the tactic, a plain explanation of the
target-side condition that let the technique land, the preconditions, the
Vectra detection angle, and concrete target-side mitigations mapped to
frameworks (MITRE ATT&CK mitigations M-codes, MITRE D3FEND, NIST CSF 2.0,
CIS Controls v8).

This is defensive hardening guidance. It is deliberately not step-by-step
offensive instruction: "how it was exploited" is the exposure/root cause, so
the reader knows what to fix. The LLM backend narrates on top of this; the KB
guarantees the guidance is grounded and works with no LLM at all.
"""
from __future__ import annotations

from typing import Any, Dict, List


def _m(control: str, detail: str, frameworks: List[str]) -> Dict[str, Any]:
    return {"control": control, "detail": detail, "frameworks": frameworks}


KB: Dict[str, Dict[str, Any]] = {
    "T1110.001": {
        "tactic": "Credential Access",
        "title": "SSH password brute-force",
        "how_exploited": (
            "The host accepted SSH password authentication and applied no login "
            "rate-limiting or account lockout, and tcp/22 was reachable from the "
            "attacker's segment. That let an attacker submit password guesses until "
            "one matched."
        ),
        "preconditions": [
            "SSH password authentication enabled (not key-only)",
            "No failed-login lockout / rate limiting (no fail2ban, low MaxAuthTries)",
            "tcp/22 reachable from the attacker's network segment",
        ],
        "detection_note": "The NDR scores the repeated auth-failure pattern as a Brute-Force detection.",
        "mitigations": [
            _m("Disable SSH password auth",
               "Set 'PasswordAuthentication no' and use key-based auth; require MFA via PAM/TOTP for interactive logins.",
               ["ATT&CK M1032", "NIST PR.AA-01", "CIS 5.2"]),
            _m("Lockout / rate-limit failed logins",
               "Deploy fail2ban or sshd 'MaxAuthTries 3' + 'LoginGraceTime' to throttle and ban brute-force sources.",
               ["ATT&CK M1036", "D3FEND D3-ANCI", "CIS 4.10"]),
            _m("Restrict SSH exposure",
               "Limit tcp/22 to a jump host / management VLAN via firewall ACL; do not expose SSH to general segments.",
               ["ATT&CK M1035", "NIST PR.AC-05", "CIS 4.4"]),
        ],
    },
    "T1496": {
        "tactic": "Impact",
        "title": "Resource hijacking (crypto mining)",
        "how_exploited": (
            "A host was able to open outbound connections to mining-pool / stratum "
            "infrastructure with no egress restriction or DNS filtering, so a miner "
            "(or mining traffic) could reach external pools and run unnoticed."
        ),
        "preconditions": [
            "Unrestricted outbound to arbitrary destinations/ports",
            "No DNS filtering of known mining pools",
            "No endpoint control flagging the miner process",
        ],
        "detection_note": "The NDR scores the stratum/pool traffic pattern as a Cryptocurrency Mining detection.",
        "mitigations": [
            _m("Default-deny egress",
               "Allow outbound only to known-good destinations via an egress proxy; block stratum ports and unknown high-port egress.",
               ["ATT&CK M1037", "D3FEND D3-OTF", "NIST PR.AC-05", "CIS 4.4"]),
            _m("DNS filtering",
               "Resolve through a filtering resolver (your Pi-hole / enterprise DNS) and block mining-pool domains.",
               ["ATT&CK M1021", "D3FEND D3-DNSTA", "CIS 9.2"]),
            _m("Endpoint detection",
               "Run EDR to flag miner binaries and sustained max-CPU processes.",
               ["ATT&CK M1040", "NIST DE.CM-01", "CIS 10.1"]),
        ],
    },
    "T1071.001": {
        "tactic": "Command and Control",
        "title": "Application-layer C2 / hidden tunnel",
        "how_exploited": (
            "A host could reach arbitrary external destinations over web ports with "
            "no outbound inspection or beaconing analysis, so C2 traffic could blend "
            "into normal HTTPS and maintain a channel."
        ),
        "preconditions": [
            "Arbitrary outbound HTTPS/HTTP permitted",
            "No TLS inspection or beaconing/JA3 analytics",
            "No egress proxy allowlist",
        ],
        "detection_note": "The NDR scores the beacon/tunnel pattern as Hidden Tunnel / External Remote Access.",
        "mitigations": [
            _m("Egress proxy with allowlist",
               "Force web egress through a proxy that allowlists destinations and logs connections.",
               ["ATT&CK M1037", "D3FEND D3-NTA", "NIST PR.AC-05", "CIS 13.3"]),
            _m("Inspect / baseline encrypted egress",
               "Apply TLS inspection where policy allows and baseline beacon intervals / JA3 fingerprints.",
               ["ATT&CK M1031", "D3FEND D3-NTCD", "CIS 13.6"]),
            _m("Control DNS",
               "Monitor and filter DNS; alert on newly-seen and algorithmically-generated domains.",
               ["ATT&CK M1021", "D3FEND D3-DNSTA", "CIS 9.2"]),
        ],
    },
    "T1048": {
        "tactic": "Exfiltration",
        "title": "Exfiltration over alternative protocol (smash-and-grab / DNS tunnel)",
        "how_exploited": (
            "Large outbound transfers and DNS queries left the host unmetered and "
            "uninspected, so data could be moved out in bulk or tunneled through DNS "
            "without tripping a volume or protocol control."
        ),
        "preconditions": [
            "No outbound data-volume thresholds",
            "Unrestricted/uninspected DNS egress",
            "No DLP on sensitive data stores",
        ],
        "detection_note": "The NDR scores the volume/tunnel pattern as Data Smuggler / Smash and Grab / Hidden DNS Tunnel.",
        "mitigations": [
            _m("Control DNS egress",
               "Force internal resolvers only; block direct external DNS; alert on high-entropy/long TXT queries.",
               ["ATT&CK M1037", "D3FEND D3-DNSTA", "CIS 9.2"]),
            _m("Data-volume thresholds",
               "Alert and throttle on anomalous outbound volume per host; the NDR already baselines this.",
               ["ATT&CK M1057", "D3FEND D3-NTA", "NIST DE.CM-01"]),
            _m("DLP on sensitive stores",
               "Classify and apply DLP egress rules to the data an attacker would grab.",
               ["ATT&CK M1057", "NIST PR.DS-05", "CIS 3.13"]),
        ],
    },
    "T1558.003": {
        "tactic": "Credential Access",
        "title": "Kerberoasting",
        "how_exploited": (
            "Service accounts had SPNs set and used weak (RC4 / short) passwords, and "
            "any authenticated domain user could request their service tickets. That "
            "let an attacker request tickets and crack them offline for the service "
            "account's password."
        ),
        "preconditions": [
            "Service accounts with SPNs and human-set / weak passwords",
            "RC4 (etype 23) tickets permitted",
            "No tiered admin separation for service accounts",
        ],
        "detection_note": "The NDR scores the SPN ticket-request pattern as Kerberoasting / Suspicious LDAP.",
        "mitigations": [
            _m("Use gMSA / long random passwords",
               "Move service accounts to group-Managed Service Accounts, or 25+ char random passwords rotated regularly.",
               ["ATT&CK M1027", "D3FEND D3-SPP", "NIST PR.AA-01", "CIS 5.2"]),
            _m("Enforce AES, disable RC4",
               "Require AES Kerberos etypes on service accounts to defeat cheap offline cracking.",
               ["ATT&CK M1041", "D3FEND D3-ST", "CIS 3.10"]),
            _m("Tiered admin + honeypot SPN",
               "Separate admin tiers, least-privilege service accounts, and a decoy SPN that alerts on any ticket request.",
               ["ATT&CK M1015", "D3FEND D3-DUC", "NIST PR.AC-04", "CIS 6.8"]),
        ],
    },
}

_GENERIC = {
    "tactic": "Unknown",
    "title": "Unmapped technique",
    "how_exploited": (
        "No KB entry for this technique yet. In general the target was reachable and "
        "lacked a control that would have blocked or flagged the technique."
    ),
    "preconditions": ["Target reachable from the attacker position",
                      "Missing preventive or detective control"],
    "detection_note": "Check whether the NDR raised a detection in the run window.",
    "mitigations": [
        _m("Least privilege + segmentation",
           "Restrict reachability to the target and apply least privilege.",
           ["NIST PR.AC-05", "CIS 4.4"]),
        _m("Detection coverage",
           "Ensure the NDR / endpoint has a detection mapped to this ATT&CK technique.",
           ["NIST DE.CM-01", "CIS 13.1"]),
    ],
}


def analyze(technique: str) -> Dict[str, Any]:
    """Return the deterministic analysis for an ATT&CK technique id."""
    entry = KB.get((technique or "").strip())
    base = dict(entry) if entry else dict(_GENERIC)
    base["technique"] = technique
    return base
