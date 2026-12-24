# Vanguard-RedSim

An **NDR detection-validation bench** for a closed lab. It fires attack *scenarios*
at your lab machines, waits, then pulls the detections your NDR platform raised and
scores coverage + detection latency. The blue-team complement to Vanguard-Triage:
RedSim generates the attack, the NDR detects it, RedSim tells you whether it did and
how fast.

## What it is — and isn't

RedSim does **not** ship weaponized exploit, C2, cryptominer, or exfil code. It is
an **orchestrator** that drives established, safe-by-design tools so your sensor sees
the traffic/technique it needs to detect:

| Scenario | Generator (established tool) | NDR detection exercised |
|---|---|---|
| SSH brute-force | `hydra` | Brute-Force |
| Crypto mining | `flightsim` (miner module) | Cryptocurrency Mining |
| C2 / hidden tunnel | `flightsim` (c2 module) | Hidden Tunnel, External Remote Access |
| Exfil / smash-and-grab | `flightsim` (tunnel-dns) | Data Smuggler, Smash and Grab, Hidden DNS Tunnel |
| AD Kerberoasting | Atomic Red Team | Kerberoasting, Suspicious LDAP |

Because the sensor scores the *traffic pattern*, these safe generators light up the
same detections a live intrusion would — and they're repeatable, labeled, and can't
actually compromise a lab host.

**Generators:** `ssh_bruteforce` (hydra), `flightsim`, `nmap` (scan/recon family),
`external_tool` (operator-supplied Impacket / NetExec / kerbrute / sqlmap / hping3),
`atomic` (Atomic Red Team), `pcap_replay` and `pcap_reorigin`.

**Coverage:** `python cli.py coverage` maps 64 NDR network detections to
generators and shows what's covered now, what's one tool away, and what needs a
real capture. See `docs/COVERAGE.md` for the full analysis and the path to ~80%.

**Replaying a customer red-team PCAP:** the `pcap_reorigin` generator rewrites a
capture's source/destination IPs to lab-valid ones before replay (so the real
attack drives your sensor even though the original IPs don't exist in the lab):
`mode: endpoints` collapses everything to `new_src → target` (simplest, destination-
only); `mode: pnat` remaps whole ranges and preserves multi-host structure. Every
lab-side address is allowlist-checked. See `scenarios/pcap_reorigin_redteam.yaml`.

## Safety boundary

Every scenario is checked against a **lab allowlist** before a packet moves. A
generator may only fire at an IP/CIDR you declare in `REDSIM_LAB_SCOPES` (default
RFC1918). Public targets are refused outright in `sealed` egress mode. There is also
a global `REDSIM_DRY_RUN=1` kill switch that turns every generator into a no-op that
only logs its plan.

## Install

```bash
pip install -r requirements.txt     # pydantic, pydantic-settings, httpx, PyYAML
cp .env.example .env                 # then edit
```

Install the generators you want on the host that will emit traffic (a Kali node in
GNS3 is ideal): `hydra`, AlphaSOC `flightsim`, `tcpreplay`, and Atomic Red Team.

## Configure (`.env`)

The two settings that make scoring real:

- `VECTRA_BASE_URL` + a token (`VECTRA_API_TOKEN`, or `VECTRA_CLIENT_ID`/`SECRET`
  for v3 OAuth2). Without these, scenarios still fire and log — they're just marked
  `UNSCORED`.
- `REDSIM_EGRESS_MODE=sealed` for a fully-closed lab; then point `flightsim` at an
  internal sink via each scenario's `params.extra: ["--sink", "<lab-ip>"]`.

Set `VECTRA_MOCK=1` to exercise the whole fire → collect → score loop with canned
detections and no appliance (demo/dev).

## Use

```bash
python cli.py doctor                    # show config + which generators are ready
python cli.py list                      # list scenarios
python cli.py run ssh-bruteforce-ubuntu # fire one scenario, score it
python cli.py suite --tags demo         # fire a set, print a coverage scorecard
python cli.py runs                      # run history
python cli.py show <run-id>             # full JSON scorecard
```

Demo loop with no tools/appliance:

```bash
VECTRA_MOCK=1 python cli.py suite --dwell 0
```

## How a run works (Febel-5 loop)

```
FRAME   resolve scenario + generator
ENRICH  allowlist / egress precheck; record the attacking host
EXECUTE fire generator -> dwell -> collect NDR detections in the window
SCORE   match observed detection types to expected; compute latency
ANALYZE how it was exploited + mitigations (KB, optionally Claude narrative)
LOG     persist events, result, scorecard (SQLite)
```

## Analysis & mitigation ("how was it exploited, how do I stop it")

Every scenario result carries an **analysis** block: the target-side root cause
that let the technique land, the preconditions, and concrete hardening mapped to
MITRE ATT&CK mitigations, MITRE D3FEND, NIST CSF 2.0 and CIS Controls v8. This is
deterministic (from `harness/mitigation_kb.py`) and always present — no LLM needed.

Optionally, Claude writes a short blue-team narrative on top of it:

- Set `REDSIM_LLM_BACKEND=claude_code` — RedSim shells out to the `claude` CLI, so
  it runs under your **Claude Pro/Max subscription with no API key**.
- The model tier follows **scenario complexity**: `simple → haiku`,
  `moderate → sonnet`, `complex → opus` (all overridable in `.env`).
- The narrative is **opt-in per run** (`--explain`, or `REDSIM_EXPLAIN_DEFAULT=1`,
  or the "Explain with Claude" toggle in the console), because headless `claude`
  calls draw on your plan's usage allowance.
- The Claude call is pure text-in/text-out (`--tools ""`, no file/shell access,
  no session persistence). If the CLI is missing or errors, the deterministic
  analysis stands and the result notes why the narrative is absent.

```bash
python cli.py run ad-kerberoasting --explain   # deterministic + Claude narrative (opus, complex)
python cli.py run ssh-bruteforce-ubuntu        # deterministic analysis only
```

Outcomes: `HIT` (all expected detections seen), `PARTIAL`, `MISS` (sent, not seen),
`NOT_FIRED` (refused, tool missing or failed), `UNSCORED` (no sensor, sensor unreachable, or
no expected detections named), `STOPPED` (you ended the run during it).

## Scenarios

YAML in `scenarios/`. Add your own — each entry declares the generator, the lab
target, the parameters, and the NDR detection types you expect:

```yaml
id: my-scenario
name: Something
technique: T1110.001
generator: ssh_bruteforce
target: "{ubuntu_host}"   # address from the console's Lab page, or write one here
params: { username: root, port: 22 }
expected_detections: [Brute-Force]
dwell_seconds: 90
```

## Tests

```bash
python selftest.py                  # offline end-to-end (13 checks)
python -m unittest tests.test_redsim
```
