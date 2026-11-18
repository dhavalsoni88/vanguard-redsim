# Vanguard-RedSim — Vectra Network Detection Coverage

Mapped against *Understanding Vectra AI Detections* (June 2026), **Network
Detections** section (Command & Control, Reconnaissance, Lateral Movement,
Exfiltration). Cloud / M365 / Azure AD / AWS detections are out of scope for a
network traffic bench and are excluded.

**64 network detections mapped.** Live source of truth: `python cli.py coverage`.

| Status | Count | Meaning |
|---|---|---|
| ● Covered now | 17 | A bundled scenario + integrated generator exercises it today |
| ○ Install a tool | 31 | Reachable now: install one standard tool a generator drives, drop in a scenario |
| ◆ PCAP re-origination | 10 | Best reached by replaying a real red-team capture with lab IPs |
| – Behavioral | 6 | Needs a baselined environment + real privileged activity over time |

**Reachable today = 58 / 64 = 90.6%.** The only detections a single-shot generator
*can't* force are the 6 **Privilege Anomaly** detections — those require Vectra to
have learned a host/privilege baseline, which means real admin activity in a running
environment, not a one-shot attack.

### How to go from 17 → ~47 fire-now (two steps)

RedSim now ships **scenarios for 47 of the 64** detections (everything in the
Covered + Install-a-tool tiers except the destructive Ransomware mass-rename, which
is documented-only). A detection becomes **▶ Fire now** in the Coverage tab when
*both* are true: a scenario is shipped (done for 47) **and** its tool is installed.
So the one action left to you is installing the tools:

```bash
sudo ./install_generators.sh          # flightsim, impacket, netexec, kerbrute, +apt tools
# on the appliance:  sudo /opt/vanguard-redsim/install_generators.sh
```

Then open **Coverage** — the rows flip to green **▶ Fire** buttons and you can run
each one right there. The 10 **pcap** detections need one of your own red-team
captures (upload on the **PCAP Replay** tab); the 6 **behavioral** can't be forced.
Before editing, set the example lab IPs/creds (`192.168.20.x`, `lab.local/admin`) in
the scenario files or override destination/source per-run in the GUI.

---

## What's covered right now (17)

Driven by the integrated generators with bundled scenarios:

- **flightsim** — Hidden Tunnel, Hidden DNS Tunnel, Cryptocurrency Mining, Suspect
  Domain Activity (DGA), Smash and Grab
- **hydra** (ssh_bruteforce) — Brute-Force (C2 + Lateral)
- **nmap** — Suspicious Port Scan, Suspicious Port Sweep, Internal Darknet Scan,
  RDP Recon, Outbound Port Sweep
- **external_tool** (Impacket / NetExec) — Kerberoasting, Suspicious LDAP Query,
  SMB Brute-Force, Suspicious Remote Execution

Run them: `python cli.py suite` (or `--tags demo`).

## The simplest path to ~80% — install these tools (31 more)

Each is a standard, publicly available security tool the existing generators
already know how to drive. Install on the firing host (a Kali node is ideal), then
use `external_tool` / `nmap` / `flightsim` scenarios:

| Tool | Unlocks (examples) |
|---|---|
| **AlphaSOC flightsim** (more modules) | External Remote Access, ICMP Tunnel, Hidden HTTP/HTTPS Tunnel, Botnet Activity, Data Smuggler |
| **Impacket** (`GetUserSPNs`, `ntlmrelayx`, `wmiexec`, `rpcdump`) | SPN Sweep, NTLM Relay, RPC Targeted Recon, Suspicious AD Operations, Targeted Weak Cipher Response |
| **NetExec / CrackMapExec** | SMB Account Scan, File Share Enumeration, Suspicious Admin |
| **kerbrute** | Kerberos Account Scan, Kerberos Brute-Sweep |
| **sqlmap** | SQL Injection Activity |
| **hping3** | Outbound DoS |
| **tor / torsocks** | TOR Activity |
| **xfreerdp** | Suspicious Remote Desktop |
| a TI indicator list | Threat Intelligence Match (connect to a known-bad IP/domain) |

For each, a scenario is just: `generator: external_tool`, a `command:` template
with `{target}`, and the `expected_detections:` names from the catalog. See
`scenarios/kerberoast_impacket.yaml` and `scenarios/remote_exec_wmi.yaml`.

## PCAP re-origination (10) — replay a real capture with lab IPs

For the bespoke C2/lateral patterns (Multi-home Fronted Tunnel, Peer-To-Peer,
Stealth HTTP Post, Suspicious Relay, Shell Knocker, Stage Loader, Automated
Replication), the cleanest route is to replay a **customer / red-team capture** —
but the original source/destination IPs don't exist in the lab. The
`pcap_reorigin` generator rewrites the capture's addresses to lab-valid IPs before
replay (`tcprewrite` + `tcpreplay`), so the real attack drives your sensor. Three
modes:

- **endpoints** — collapse all traffic to one lab conversation `new_src → target`.
  The simplest "destination only" option: set `new_src` (or `lab_src`) and the lab
  `target`; everything in the capture becomes that one conversation.
- **pnat** — structure-preserving: map whole ranges
  (`"203.0.113.0/24:192.168.20.0/24"`) so a multi-host capture keeps its shape,
  just inside lab address space.
- **map** — explicit `--srcipmap` / `--dstipmap` range remaps.

Every lab-side address is allowlist-checked before anything runs; checksums are
fixed after rewrite. No iface → rewrite-only (produces the re-originated pcap to
replay later); with `iface` → rewrites then replays on the sensor-mirrored
interface. See `scenarios/pcap_reorigin_redteam.yaml`.

## The 6 we can't force with a generator (behavioral)

Privilege Anomaly: Unusual Account on Host / Unusual Host / Unusual Service /
Unusual Service – Insider / Unusual Service from Host / Unusual Trio.

These fire when Vectra observes a deviation from a **learned privilege baseline**.
There's no single packet stream that triggers them — they need a running
environment where the sensor has modeled normal admin/service behavior, then real
(or scripted-over-days) anomalous privileged access. Flag them honestly in a PoV as
"requires a baselined environment," not a one-shot simulation.

---

## Safety

Every generator fires only at allowlisted lab targets (`REDSIM_LAB_SCOPES`), public
targets are refused in sealed egress mode, and `REDSIM_DRY_RUN=1` turns every
generator into a plan-only no-op. `external_tool` runs only the command the
operator supplies, against an allowlisted target — it authors no exploit logic of
its own.
