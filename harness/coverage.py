"""
NDR NETWORK-detection coverage map.

Grounded in "Understanding NDR network detections" (June 2026), Network Detections
section. Each entry maps a NDR network detection to the generator that exercises
it, the primary ATT&CK technique, and a coverage status:

  covered  : a bundled scenario + an integrated generator already exercises it
  tool     : reachable now by installing a standard tool the integrated generators
             drive (nmap / flightsim module / hydra / Impacket / CrackMapExec / etc.)
             and dropping in a scenario — the "simplest path to ~80%"
  pcap     : best reached by re-originating a real red-team capture (pcap_reorigin)
  behavioral: needs a baselined environment + real privileged activity over time
             (NDR privilege-anomaly models); not a single-shot generator

Cloud / M365 / Azure AD / AWS detections in the catalog are out of scope for a
network traffic bench and are intentionally excluded.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

# (name, category, attack, generator, how, status)
ENTRIES: List[Tuple[str, str, str, str, str, str]] = [
    # ---------------- Command & Control ----------------
    ("Hidden Tunnel", "C2", "T1572", "flightsim", "flightsim c2 module", "covered"),
    ("Hidden DNS Tunnel", "C2", "T1071.004", "flightsim", "flightsim tunnel-dns", "covered"),
    ("Cryptocurrency Mining", "C2", "T1496", "ndr_canary", "canary: mining user-agent (needs controlled egress to an external host)", "covered"),
    ("Brute-Force", "C2", "T1110", "ssh_bruteforce", "hydra", "covered"),
    ("Outbound Port Sweep", "C2", "T1018", "nmap", "nmap port sweep", "covered"),
    ("Suspect Domain Activity", "C2", "T1568", "flightsim", "flightsim dga", "covered"),
    ("External Remote Access", "C2", "T1219", "flightsim", "flightsim c2 / RAT pattern", "tool"),
    ("ICMP Tunnel", "C2", "T1095", "flightsim", "flightsim tunnel-icmp", "tool"),
    ("Hidden HTTP Tunnel", "C2", "T1071.001", "flightsim", "flightsim c2 (http)", "tool"),
    ("Hidden HTTPS Tunnel", "C2", "T1071.001", "flightsim", "flightsim c2 (https)", "tool"),
    ("Malware Update", "C2", "T1105", "external_tool", "curl/wget to flagged domain", "tool"),
    ("TOR Activity", "C2", "T1090.003", "external_tool", "tor / torsocks", "tool"),
    ("Threat Intelligence Match", "C2", "T1071", "external_tool", "connect to a TI indicator", "tool"),
    ("NDR Threat Intelligence Match", "C2", "T1071", "external_tool", "connect to a TI indicator", "tool"),
    ("Botnet Activity", "C2", "T1110", "flightsim", "flightsim spambot / irc", "tool"),
    ("Outbound DoS", "C2", "T1498", "external_tool", "hping3 flood", "tool"),
    ("Multi-home Fronted Tunnel", "C2", "T1572", "pcap_reorigin", "re-originate capture", "pcap"),
    ("Peer-To-Peer", "C2", "T1090", "pcap_reorigin", "re-originate capture", "pcap"),
    ("Stealth HTTP Post", "C2", "T1071.001", "pcap_reorigin", "re-originate capture", "pcap"),
    ("Suspicious HTTP", "C2", "T1071.001", "pcap_reorigin", "re-originate capture", "pcap"),
    ("Suspicious Relay", "C2", "T1090", "pcap_reorigin", "re-originate capture", "pcap"),

    # ---------------- Reconnaissance ----------------
    ("Suspicious Port Scan", "Recon", "T1046", "nmap", "nmap port scan", "covered"),
    ("Suspicious Port Sweep", "Recon", "T1046", "nmap", "nmap port sweep", "covered"),
    ("Internal Darknet Scan", "Recon", "T1018", "nmap", "nmap sweep incl. dark IPs", "covered"),
    ("RDP Recon", "Recon", "T1018", "nmap", "nmap rdp-ntlm-info", "covered"),
    ("Kerberoasting: Weak Cipher Request", "Recon", "T1558.003", "external_tool", "Impacket GetUserSPNs", "covered"),
    ("Suspicious LDAP Query", "Recon", "T1482", "external_tool", "ldapsearch / windapsearch", "covered"),
    ("Kerberoasting: SPN Sweep", "Recon", "T1558.003", "external_tool", "Impacket / BloodHound", "tool"),
    ("Kerberos Account Scan", "Recon", "T1087", "external_tool", "kerbrute userenum", "tool"),
    ("Kerberos Brute-Sweep", "Recon", "T1110", "external_tool", "kerbrute bruteforce", "tool"),
    ("RPC Recon", "Recon", "T1082", "nmap", "nmap rpc/msrpc scan", "tool"),
    ("RPC Targeted Recon", "Recon", "T1087", "external_tool", "Impacket rpcdump", "tool"),
    ("SMB Account Scan", "Recon", "T1087", "external_tool", "CrackMapExec/NetExec", "tool"),
    ("File Share Enumeration", "Recon", "T1135", "external_tool", "CrackMapExec shares", "tool"),

    # ---------------- Lateral Movement ----------------
    ("Brute-Force", "Lateral", "T1110", "ssh_bruteforce", "hydra", "covered"),
    ("SMB Brute-Force", "Lateral", "T1110", "external_tool", "CrackMapExec/NetExec", "covered"),
    ("Suspicious Remote Execution", "Lateral", "T1021", "external_tool", "Impacket wmiexec/psexec/smbexec", "covered"),
    ("Credential Access via NTLM Relay", "Lateral", "T1557", "external_tool", "Impacket ntlmrelayx", "tool"),
    ("Kerberoasting: Targeted Weak Cipher Response", "Lateral", "T1558.003", "external_tool", "Impacket", "tool"),
    ("Suspicious Active Directory Operations", "Lateral", "T1207", "external_tool", "Impacket / BloodHound", "tool"),
    ("Suspicious Admin", "Lateral", "T1078", "external_tool", "CrackMapExec admin action", "tool"),
    ("Suspicious Remote Desktop", "Lateral", "T1021.001", "external_tool", "xfreerdp", "tool"),
    ("SQL Injection Activity", "Lateral", "T1190", "external_tool", "sqlmap", "tool"),
    ("Ransomware File Activity", "Lateral", "T1486", "external_tool", "SMB mass-rename pattern", "tool"),
    ("ICMP Tunnel: Client", "Lateral", "T1095", "flightsim", "flightsim tunnel-icmp", "tool"),
    ("ICMP Tunnel: Server", "Lateral", "T1095", "pcap_reorigin", "re-originate capture", "pcap"),
    ("Automated Replication", "Lateral", "T1210", "pcap_reorigin", "re-originate capture", "pcap"),
    ("Shell Knocker Client", "Lateral", "T1205", "pcap_reorigin", "re-originate capture", "pcap"),
    ("Shell Knocker Server", "Lateral", "T1205", "pcap_reorigin", "re-originate capture", "pcap"),
    ("Stage Loader", "Lateral", "T1210", "pcap_reorigin", "re-originate capture", "pcap"),
    ("Privilege Anomaly: Unusual Account on Host", "Lateral", "T1078", "-", "needs baselined env", "behavioral"),
    ("Privilege Anomaly: Unusual Host", "Lateral", "T1078", "-", "needs baselined env", "behavioral"),
    ("Privilege Anomaly: Unusual Service", "Lateral", "T1078", "-", "needs baselined env", "behavioral"),
    ("Privilege Anomaly: Unusual Service - Insider", "Lateral", "T1078", "-", "needs baselined env", "behavioral"),
    ("Privilege Anomaly: Unusual Service from Host", "Lateral", "T1078", "-", "needs baselined env", "behavioral"),
    ("Privilege Anomaly: Unusual Trio", "Lateral", "T1078", "-", "needs baselined env", "behavioral"),

    # ---------------- Exfiltration ----------------
    ("Smash and Grab", "Exfil", "T1030", "flightsim", "flightsim exfil", "covered"),
    ("Hidden DNS Tunnel", "Exfil", "T1048", "flightsim", "flightsim tunnel-dns", "covered"),
    ("Data Smuggler", "Exfil", "T1041", "flightsim", "flightsim exfil (volume)", "tool"),
    ("Hidden HTTP Tunnel", "Exfil", "T1048", "flightsim", "flightsim / pcap", "tool"),
    ("Hidden HTTPS Tunnel", "Exfil", "T1048", "flightsim", "flightsim / pcap", "tool"),
    ("ICMP Tunnel", "Exfil", "T1095", "flightsim", "flightsim tunnel-icmp", "tool"),
    ("Data Gathering", "Exfil", "T1074", "external_tool", "SMB bulk pull", "tool"),
    ("Threat Intelligence Match", "Exfil", "T1041", "external_tool", "exfil to a TI indicator", "tool"),
]

_STATUS_ORDER = ["covered", "tool", "pcap", "behavioral"]


def summarize(ready_generators: Dict[str, bool] = None) -> Dict[str, object]:
    by_status = {s: 0 for s in _STATUS_ORDER}
    for (_n, _c, _a, _g, _h, status) in ENTRIES:
        by_status[status] = by_status.get(status, 0) + 1
    total = len(ENTRIES)
    reachable = by_status["covered"] + by_status["tool"] + by_status["pcap"]
    return {
        "total": total,
        "by_status": by_status,
        "reachable": reachable,
        "reachable_pct": round(100.0 * reachable / total, 1),
        "covered_pct": round(100.0 * by_status["covered"] / total, 1),
    }


def detection_history(results: List[dict], keep: int = 5) -> Dict[str, List[dict]]:
    """Expected detection name -> its latest scored tries, newest first.

    `results` are stored scenario results, newest first (RunStore.results_since).
    """
    from .scoring import _matches
    out: Dict[str, List[dict]] = {}
    for r in results:
        for name in r.get("expected") or []:
            tries = out.setdefault(name, [])
            if len(tries) >= keep:
                continue
            times = [d["first_timestamp"] for d in r["matched_detections"]
                     if _matches(name, d["detection_type"])]
            tries.append({
                "run_id": r["run_id"], "scenario_id": r["scenario_id"], "ts": r["ts"],
                "seen": bool(times),
                "latency_s": round(max(0.0, min(times) - r["fire"]["started_at"]), 1) if times else None,
            })
    return out


def by_category() -> Dict[str, List[Tuple[str, str, str, str, str, str]]]:
    out: Dict[str, List] = {}
    for e in ENTRIES:
        out.setdefault(e[1], []).append(e)
    return out
