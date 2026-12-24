# Vanguard-RedSim — CLI & Operator Guide

Everything the bench does from the command line, plus the web console. Vanguard-RedSim
fires attack **scenarios** at your lab, waits, pulls the detections your NDR brain
raised, and scores coverage + detection latency — safely, in a closed lab.

---

## 1. Install

```bash
cd vanguard-redsim
pip install -r requirements.txt
cp .env.example .env            # then edit (see §7)
```

On the host that will emit traffic (a Kali node in GNS3 is ideal), install the
generators you want to use: `hydra`, AlphaSOC `flightsim`, `nmap`, the `tcpreplay`
suite (`tcprewrite`/`tcpprep`/`tcpreplay`), and your offensive tools for
`external_tool` scenarios (Impacket, NetExec, kerbrute, sqlmap, …).

Check what's wired up:

```bash
python cli.py doctor
```

---

## 2. Command summary

| Command | What it does |
|---|---|
| `python cli.py list` | List bundled scenarios |
| `python cli.py run <id> [opts]` | Fire one scenario and score it |
| `python cli.py suite [opts]` | Fire a set of scenarios, print a coverage scorecard |
| `python cli.py coverage` | Print the full NDR network-detection coverage matrix |
| `python cli.py runs` | List recent runs |
| `python cli.py show <run-id>` | Print a run's full JSON scorecard |
| `python cli.py doctor` | Show config + which generators / integrations are ready |
| `python cli.py serve [opts]` | Start the web console |

---

## 3. `run` — fire one scenario

```
python cli.py run <scenario-id> [--dwell N] [--dry-run] [--explain] [--tune]
```

| Option | Meaning |
|---|---|
| `--dwell N` | Seconds to wait after firing before collecting detections. `0` = no wait (demo). Omitted = the scenario's own dwell, else `REDSIM_DWELL_SECONDS`. |
| `--dry-run` | Don't actually fire — log the exact command the generator *would* run. Safe way to preview. |
| `--explain` | Also generate the Claude analysis narrative (uses your plan's usage; needs `REDSIM_LLM_BACKEND=claude_code`). The deterministic "how exploited / how to fix" analysis always prints regardless. |
| `--tune` | If the sensor doesn't raise the expected detection, re-shape the traffic and fire again until it does (or the attempt cap is hit). See §4b. |

**Examples**

```bash
# Preview what the SSH brute-force would run, no traffic:
python cli.py run ssh-bruteforce-ubuntu --dry-run

# Fire it for real, wait 90s, score against NDR:
python cli.py run ssh-bruteforce-ubuntu --dwell 90

# Kerberoasting with the Claude opus-tier write-up:
python cli.py run ad-kerberoasting --explain

# Fast demo of the port scan (instant dwell, mock-friendly):
python cli.py run port-scan-host --dwell 0

# Fire and, if nothing is detected, let it tune the traffic and retry:
python cli.py run rdp-recon --tune
```

What you get back: the fire status (FIRED / SIMULATED / SKIPPED), the exact command,
expected vs observed detections, detection latency, and the Analysis & Mitigation block.

---

## 4. `suite` — fire a set and score coverage

```
python cli.py suite [--tags t1,t2] [--dwell N] [--dry-run] [--explain] [--tune]
```

| Option | Meaning |
|---|---|
| `--tags a,b` | Only scenarios tagged with any of these (e.g. `--tags demo`, `--tags recon`). Omitted = all scenarios. |
| `--dwell`, `--dry-run`, `--explain`, `--tune` | As in `run`. |

**Examples**

```bash
python cli.py suite --tags demo --dwell 0        # quick demo of the demo set
python cli.py suite                              # everything, real dwell
python cli.py suite --tags recon --dry-run       # preview the recon scenarios
```

Prints a scorecard: per scenario the outcome (HIT / MISS / PARTIAL / NOT_FIRED /
UNSCORED) and latency, plus an overall **coverage %**.

---

## 5. `coverage` — detection coverage matrix

```bash
python cli.py coverage
```

Prints every NDR **network** detection mapped to the generator that exercises it,
its ATT&CK id, and a status: `●covered` (bundled scenario), `○tool` (install a
standard tool + drop in a scenario), `◆pcap` (re-originate a capture), `–behavioral`
(needs a learned baseline — the Privilege-Anomaly family). A `✓` means that
generator's tool is installed on this host. See `docs/COVERAGE.md` for the writeup.

---

## 6. `runs` / `show` / `doctor` / `serve`

```bash
python cli.py runs                 # recent runs: id, coverage%, hits/total
python cli.py show <run-id>        # full JSON scorecard for one run
python cli.py doctor               # config, generator readiness, NDR + LLM status
python cli.py serve --host 0.0.0.0 --port 8077   # web console
```

`serve` options: `--host` (default `0.0.0.0`), `--port` (default `8077`).

---

## 7. Configuration (`.env`)

Key settings (full list in `.env.example`). The console's **Lab**, **Sensor** and **System**
pages write most of them for you and apply them without a restart. After editing the file by
hand, restart the service. A variable set in the real environment, such as on a Docker node,
wins over the file at the next start.

| Variable | Purpose |
|---|---|
| `REDSIM_LAB_SCOPES` | CIDRs generators may fire at. **Everything else is refused.** |
| `REDSIM_EGRESS_MODE` | `sealed` (internal only) or `controlled` (limited egress). |
| `REDSIM_LAB_HOSTS` | Addresses of the lab machines, as `windows_server=10.1.1.30,traffic_sink=10.1.1.9`. Names left out keep their default. |
| `REDSIM_LAB_DOMAIN` / `REDSIM_LAB_USER` / `REDSIM_LAB_PASSWORD` | The lab login attacks use on Windows and the domain. |
| `REDSIM_DRY_RUN` | `1` = global kill switch; every generator simulates. |
| `REDSIM_TUNE_MAX_ITERATIONS` | Most fires per scenario when `--tune` is on (default 3). |
| `VECTRA_BASE_URL` + `VECTRA_API_TOKEN` (or `VECTRA_CLIENT_ID`/`SECRET`) | Turns on detection scoring. Without it, runs fire & log but are `UNSCORED`. |
| `VECTRA_MOCK` | `1` = score against canned detections (demo/dev, no appliance). |
| `REDSIM_LLM_BACKEND` | `none`, `claude_code` (Claude narrative, Pro/Max sub), or `codex` (ChatGPT Codex narrative, Plus/Pro sub). |
| `REDSIM_MODEL_SIMPLE/MODERATE/COMPLEX` | Claude model tier per scenario complexity. |
| `REDSIM_CODEX_MODEL_SIMPLE/MODERATE/COMPLEX` | Codex model tier per complexity (blank = codex default). |
| `REDSIM_CLAUDE_CLI` / `REDSIM_CODEX_CLI` | Override the CLI command if not `claude` / `codex` on PATH. |
| `REDSIM_EXPLAIN_DEFAULT` | `1` = run the AI narrative on every fire by default. |
| `REDSIM_*_PATH` | Paths to hydra / flightsim / nmap / tcpreplay / tcprewrite if not on PATH. |

---

## 7b. Maximizing detection coverage

Out of the box, **17** detections fire (the generators that need only
nmap/hydra/tcpreplay). RedSim ships **scenarios for 47 of the 64** detections — the
rest of the Covered+Tool tiers just need their tool installed. One command does that:

```bash
sudo ./install_generators.sh          # local/server
sudo /opt/vanguard-redsim/install_generators.sh   # appliance, after first boot
```

It installs flightsim, Impacket, NetExec, kerbrute, BloodHound, plus hping3 / tor /
sqlmap / freerdp2 / ldap-utils. Then the **Coverage** page marks every detection
whose scenario + tool are both ready as **Ready**: select it and fire.
The scenarios start with example lab addresses and an example login: set your own once on the
console's **Lab** page and every scenario follows. The 10 **pcap** detections need your own capture (Captures page); the 6
**behavioral** (Privilege-Anomaly) need a learned baseline and can't be single-shot.

## 4b. Tuning the traffic until it's detected

`--tune` (CLI) or **Tune until the sensor detects it** (the Scenarios page) turns a
single shot into a short feedback loop:

1. **Recipe seed.** Before firing, RedSim looks up a known-good parameter set for the
   expected detection (e.g. a port scan wants one host, many ports, fast timing) and
   applies it. This alone fixes most "fired but wrong parameters" misses, and needs no
   AI backend.
2. **Adjust and retry.** If the sensor still raises nothing, and an AI backend is set
   (System page), the model is asked for the next parameter set — chosen **only** from a
   small allowlist of safe knobs per generator (nmap profile and ports, flightsim module,
   SSH task count). RedSim validates the choice, re-fires, and repeats up to
   `REDSIM_TUNE_MAX_ITERATIONS` (default 3) times or until detected.

The model never writes a command or a target — it only picks from the allowed knobs, so
tuning can reshape traffic but can't author an attack or reach a new host. `external_tool`
scenarios have no safe knob, so they fire once without tuning, and behavioral detections
(which need a learned baseline) are never tuned. Tuning needs a connected sensor for its
yes/no signal, and each retry costs another dwell, so a tuned run takes longer.

## 8. Writing your own scenario

Drop a YAML in `scenarios/`. The fields:

```yaml
id: my-scenario                 # unique id
name: Human readable name
technique: T1110.001            # ATT&CK id (drives the mitigation KB + model tier)
generator: ssh_bruteforce       # ssh_bruteforce | flightsim | nmap | external_tool
                                #  | pcap_reorigin | pcap_replay | atomic
target: "{ubuntu_host}"         # a lab host by name, or an address or CIDR (must be in REDSIM_LAB_SCOPES)
params: { ... }                 # generator-specific (see below)
expected_detections: [Brute-Force]   # NDR detection names you expect to fire
dwell_seconds: 90
complexity: simple              # simple|moderate|complex -> LLM model tier
tags: [recon, demo]
```

Lab host names: `{windows_server}`, `{domain_controller}`, `{ubuntu_host}`, `{web_server}`, `{traffic_sink}`, `{whole_subnet}`, `{replay_source}`.
They work in `target` and anywhere in `params`; the addresses come from the Lab page. Keep the
quotes, YAML needs them. `update.sh` resets the shipped scenario files, so put changes in a file
of your own.

### Generator params cheat-sheet

- **ssh_bruteforce** — `username`, `port`, `wordlist`, `tasks`, `stop_on_success`
- **flightsim** — `module` (c2 | miner | tunnel-dns | tunnel-icmp | dga | …), `extra: ["--sink","<lab-ip>"]` (required in sealed egress)
- **nmap** — `profile` (port_scan | port_sweep | darknet | rdp_recon | rpc_recon | smb_recon | full | raw), `ports`, `flags: [...]`
- **external_tool** — `command` (template; `{target}` / `{ip}` / `{source_ip}` and the lab login `{domain}` / `{user}` / `{password}` substituted), `label`. The workhorse for Impacket / NetExec / kerbrute / sqlmap / hping3.
- **pcap_reorigin** — `pcap`, `mode` (endpoints | pnat | map), `new_src`/`lab_src`, `pnat: ["oldCIDR:newCIDR"]`, `iface` (blank = rewrite only), `mbps`, `loop`
- **atomic** — `atomic` (ATT&CK test id), `test_numbers`

Example external_tool scenario (SMB brute-force via NetExec):

```yaml
id: smb-bruteforce
name: SMB Brute-Force
technique: T1110
generator: external_tool
target: 192.168.20.30
params:
  command: "nxc smb {target} -u users.txt -p passwords.txt"
  label: netexec
expected_detections: [SMB Brute-Force]
```

---

## 9. Replaying a customer / red-team PCAP

The original capture's IPs won't exist in your lab, so `pcap_reorigin` rewrites them
first (`tcprewrite`), then replays (`tcpreplay`).

```yaml
# endpoints mode — collapse everything to one lab conversation (dest-only / custom src+dst)
id: redteam-replay
name: Customer red-team capture
generator: pcap_reorigin
target: 192.168.20.55            # new destination (lab)
params:
  pcap: /path/to/customer.pcap
  mode: endpoints
  new_src: 192.168.20.10         # new source (lab); omit to default to lab_src
  iface: eth1                    # mirrored to the sensor; omit to only produce the rewritten pcap
expected_detections: [Hidden HTTP Tunnel]
```

Other modes: `pnat` (`pnat: ["203.0.113.0/24:192.168.20.0/24"]`) keeps a multi-host
capture's structure inside lab space; `map` does explicit `--srcipmap`/`--dstipmap`.
Every lab-side address is allowlist-checked before anything runs. No `iface` → it just
produces the re-originated `.pcap` for you to replay later.

---

## 10. Web console (no commands)

```bash
python cli.py serve            # then open http://<host>:8077
```

### Sign-in

The first visit asks you to choose the console password. Do that right after installing:
until then, whoever opens the page first chooses it. Or set it on the box beforehand:

```bash
python cli.py password         # set or reset it; signs every browser out
```

Run it from the install folder, so it reads the same `.env` as the service. On a host set up
with `install.sh`:

```bash
cd /opt/vanguard-redsim && sudo .venv/bin/python cli.py password
```

There is one shared password for everybody. A sign-in lasts 12 hours, or until the console
restarts. Five wrong tries block that address for a minute. The console speaks plain HTTP, so the
password crosses the lab network unencrypted: use one you use nowhere else, or put an HTTPS proxy
in front.

Scripts that call the API sign in first and keep the cookie:

```bash
curl -c jar -H 'Content-Type: application/json' -d '{"password":"..."}' http://<host>:8077/api/session
```

```bash
curl -b jar http://<host>:8077/api/runs
```

### Stopping

**Stop everything** is in the sidebar whenever something runs, and each run has its own
**Stop this run**. It kills the attack tool and whatever that started, ends the wait, and clears the
queue. The attack it interrupted is marked `STOPPED` and never counts as a miss. Traffic already
sent, and anything a tool already changed on a target, stays as it is.

### Pages

The sidebar has two groups.

**Test**

- **Overview**: the last run attack by attack (when it fired, when the sensor saw it),
  what needs a decision, and recent runs.
- **Runs**: every stored run. Open one for its timeline, event log, and the analysis and
  mitigation of each attack. Runs in progress also show in the sidebar.
- **Scenarios**: pick one or more attacks and fire them. Set how long to listen after each
  attack (each scenario's own wait by default), internet egress for this run, an AI
  explanation, and other target or source addresses.
- **Coverage**: all 64 detections by attack stage: missed, seen (with the time to detect),
  ready to test, or what is missing. Results are from the last 30 days.
- **Captures**: upload a capture, choose how to rewrite its addresses, name what the sensor
  should raise, and replay it. Without an interface it is only rewritten, not sent.

**Manage**

- **Lab**: addresses of the lab machines, the lab login, the allowed address ranges, internet
  egress and dry run. It can ping the hosts and tell you whether an address would be allowed.
  Only private ranges can be added here; a public one has to go in `.env` by hand.
- **Sensor**: address and credentials of the NDR, or mock data for a demo.
- **System**: which generators are installed, the AI write-up
  (see below), guardrails, and the console password.

Runs go one at a time, and a second one waits in a queue, so one run never takes credit
for another's detections. The page needs no internet: fonts and styles come from the appliance.

All runs stream live over WebSocket; a late joiner sees the history replay.

---

## 11. AI analysis backend — Claude or ChatGPT Codex

The **Analysis & Mitigation** block ("how the target was exploited / how to prevent
it") always shows a deterministic, framework-mapped analysis from the built-in
knowledge base. On top of that you can have **Claude** or **ChatGPT Codex** write a
short blue-team narrative, grounded in that KB and the real run outcome. Both run
under your own **interactive subscription sign-in** on the box — **no API key**.

### Configure it from the GUI (recommended)

Open the console → **System** → **AI write-up**:

1. **Written by** — nobody, `Claude Code`, or `ChatGPT Codex`. The panel shows whether
   its CLI is installed and signed in.
2. Set the **Command** (default `claude` / `codex`) and the **model per
   complexity** (simple / moderate / complex — RedSim picks the tier from each
   scenario's `complexity`). For Codex, leave models blank to use its default.
3. Tick **Write one for every run** if you want it always (otherwise tick
   **Write an AI explanation** on the Scenarios page).
4. **Save.** It writes to the appliance's `.env` **and** applies immediately —
   no restart. The next run with an explanation uses the new backend.

### Two sign-in methods (both on the System page)

Each backend has a **Sign in with** selector:

- **API key** — paste an Anthropic (`ANTHROPIC_API_KEY`) or OpenAI (`OPENAI_API_KEY`)
  key and Save. Fully configured from the GUI, no console step. The key is stored
  write-only (shows as `********`, never echoed back). **Sign out**
  clears it. Use this for one-field setup or for whoever runs the tool with an API key.
- **Subscription** — runs under your Claude Pro/Max or ChatGPT Plus/Pro sign-in with
  **no API key**. Two ways to complete the one-time login:
  1. **Import login session from the GUI (no console).** On any computer that has a
     browser, run `claude login` / `codex login`, then copy the contents of
     `~/.claude/.credentials.json` (Claude) or `~/.codex/auth.json` (Codex) and paste
     it into **System → AI write-up → Import a sign-in from another computer**. RedSim writes
     it onto the appliance and the panel shows **Signed in**. This is the reliable headless
     route (Codex especially, since its login uses a localhost callback).
  2. **Console login on the appliance.** GNS3 console → login `redsim`/`vanguard`:
     ```bash
     claude login     # Claude Code backend  (Pro/Max)
     codex  login     # ChatGPT Codex backend (Plus/Pro)
     ```
  Either way the panel shows **Signed in**, **Installed, not signed in** or
  **Not installed**, and has a **Sign out** button that removes the session.

If a backend shows **Not installed**, its CLI isn't installed on the appliance — install
it (`npm i -g @anthropic-ai/claude-code`, or OpenAI's `codex` per their docs) or point
the **Command** field at its full path.

### Or configure it from the CLI / .env

The same settings are plain env vars (see §7): set `REDSIM_LLM_BACKEND=claude_code`
or `=codex`, the matching model tiers, and `REDSIM_EXPLAIN_DEFAULT=1`, then
`systemctl restart vanguard-redsim`. Add `--explain` to any `run`/`suite` to force the
narrative for a single invocation.

## Guardrails (loop breaker + AI budget)

Two safety nets, editable under **System → Guardrails** (or `.env`):

- **Loop circuit breaker** (`REDSIM_LOOP_THRESHOLD`, default 3): each scenario attempt is hashed
  (generator + technique + target + params). If the same action repeats with no new detection,
  it counts as stale; after N stale repeats within one run it is skipped and logged as a
  `GUARDRAIL` event instead of firing again.
- **Per-run AI budget** (`REDSIM_MAX_LLM_CALLS` 20, `REDSIM_MAX_TOKENS_PER_RUN` 80000 estimated,
  `REDSIM_MAX_PROMPT_CHARS` 12000): when a cap is hit the narrative is skipped and the built-in
  analysis is kept, so the run still completes at zero AI cost. Subscription CLIs don't report
  usage, so tokens are estimated (~4 chars/token). The budget is checked before each call and
  charged after it, so a single response can overshoot the remaining budget — it is a soft cap,
  not a strict ceiling (the call-count and prompt-size caps are exact).
- `REDSIM_RUN_TTL` (default 0 = off) stops firing new scenarios after N seconds.
- `REDSIM_GUARDRAILS=0` disables everything; a limit of 0 means unlimited.

## Instant detection canaries (`ndr_canary`)

Some NDR detections key on a protocol artifact rather than a real payload, so they
can be lit up in seconds with a benign signal and no attack tooling. The
`ndr_canary` generator ships these documented safe triggers (source: published
NDR-vendor "triggering detections for testing" analyst guidance):

| signature | detection | how |
|---|---|---|
| `crypto_mining` | Cryptocurrency Mining | HTTP requests carrying mining-tool user agents (`cpuminger`, `cgminer`) |

Cryptocurrency Mining is an **outbound-to-internet** detection: the sensor must
see the mining user-agent on egress, so the request has to reach a **real external
host** and complete. The shipped scenario targets `google.com` (benign, stable — the host the
vendor KB uses for this test).

By default a sealed lab **skips** it ("public target refused"). To enable it
*without* opening the whole lab, add just that host to the canary's narrow egress
allowlist — everything else stays sealed:

```
REDSIM_CANARY_EGRESS_HOSTS=google.com    # or on the Lab page; in .env, then restart
```

(The broad knobs `egress_mode != sealed` + `REDSIM_ALLOW_PUBLIC_TARGETS=1` also
work, but they unseal egress for every scenario — prefer the allowlist.)
Fire it from the Coverage page (select *Cryptocurrency Mining*) or:

```
python3 cli.py run --scenario trigger-crypto-mining
```

Ready whenever `curl` is present, so it needs none of the heavier generators.

## Generator availability: "optional" vs "unavailable"

In **System → Generators**, a generator shows one of three states:

- **Ready** — its tool is present and usable.
- **Optional, not set up** — it is an optional integration that is simply not configured yet
  (e.g. `atomic`, which needs `REDSIM_ATOMIC_RUNNER` pointing at a Windows/AD
  runner). This is expected, not an error; the row says why.
- **Missing** — a required tool is missing. The row says which.

## Per-scenario controlled egress (override sealed mode)

Sealed mode refuses any internet-bound scenario (flightsim, a public canary, an
external_tool hitting a public host). To run **one** scenario against the internet
in a controlled way, without unsealing the whole lab, enable its `allow_egress`:

- **GUI:** Scenarios → tick **Open internet egress for this run**, then fire.
- **Per-scenario (static):** add `allow_egress: true` to the scenario YAML.

Either way, only that run bypasses sealed mode; every other scenario stays sealed.
This is **app policy only** — the lab firewall must also permit the egress, and the
traffic must cross the sensor, or no detection fires.
