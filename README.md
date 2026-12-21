<h1 align="center">navi</h1>
<p align="center"><b>A Deterministic Agentic Engine and CLI for Exposure Management.</b></p>
<p align="center">
Built on Tenable. Grounded in your data. Reproducible by design.
</p>

<p align="center">
<a href="https://github.com/packetchaos/navi/wiki">Wiki</a> ·
<a href="https://deepwiki.com/packetchaos/navi">DeepWiki</a> ·
<a href="PUSH.md">Remote Execution</a> ·
<a href="RESEND_SETUP.md">Email Setup</a>
</p>

<p align="center">
<a href="https://deepwiki.com/packetchaos/navi"><img src="https://deepwiki.com/badge.svg" alt="Ask DeepWiki"></a>
</p>

---

navi turns your Tenable exposure data into something an AI agent — or an engineer at a
terminal — can act on with confidence. It syncs Tenable Vulnerability Management, Tenable One,
and Tenable WAS into a local, queryable database, exposes every capability as a real tool, and
powers **navi Ensemble**, a team of specialist agents that each find one class of exposure. No
dashboards to click through, no data left on the table, and — crucially — nothing made up.

## Why "deterministic agentic"?

Most AI agents guess. They summarize, approximate, and occasionally invent an asset or a CVE
that was never there. That's fine for a chat. It is unacceptable for security work, where a
wrong answer means an unpatched host or a bad decision made with confidence.

navi is a **Deterministic Agentic Engine**: every answer an agent gives and every action it
takes is a real, reproducible tool call — against a local mirror of *your* Tenable data
(`navi.db`) or the Tenable API directly. Ask the same question twice and you get the same
answer. There is no hallucinated finding, no fabricated asset, no fuzzy summary standing in for
ground truth.

The intelligence lives in the **orchestration** — deciding what to hunt, how to tag, when to
scan, what to remediate. The **facts** always come from your data. That separation is the whole
point: agentic flexibility on top of deterministic truth.

## How it fits together

```mermaid
flowchart LR
    T[Tenable VM / One / WAS] -->|sync| N[navi engine]
    N <-->|SQL| DB[(navi.db)]
    N -->|API writes| T
    subgraph Agent side
      C[Claude / any MCP client] --> M[navi-mcp server]
      SK[Skills] -.guides.-> C
    end
    M -->|deterministic tool calls| N
    EN[navi Ensemble] -->|read-only SQL| DB
    EN -->|confirmed tag / ACR writes| N
```

navi is four things that reinforce each other:

- **The engine (CLI).** `navi` pulls Tenable data into `navi.db`, a local SQLite mirror you can
  query in milliseconds, and turns tagging, ACR calibration, scanning, exporting, and
  remediation into single commands. This is the deterministic core everything else drives.
- **The MCP server.** `navi-mcp` exposes the engine to any MCP-capable AI (Claude and others)
  as typed tools, behind a write-gate so read operations are always safe and state-changing
  actions require an explicit opt-in.
- **The Skills.** Packaged best-practice playbooks that teach an agent *how to drive navi
  well* — the right selectors, the safe patterns, the gotchas — so the model orchestrates
  instead of improvises.
- **navi Ensemble.** A team of 43 exposure-management specialists with a local web console.
  Each one looks for one kind of exposure — known-exploited vulnerabilities, end-of-life
  software, weak or expiring crypto, unowned assets, scan blind spots, shadow AI, IoT and OT
  devices — using SQL and rules over `navi.db`, and writes tags and ACR back through navi only
  after a preview and a confirmation.

## navi Ensemble

[navi Ensemble](https://github.com/packetchaos/ensemble) is the specialist-agent layer built on
navi. It grew out of **The Hounds** proof of concept and is now a full product: findings are
deterministic (the same `navi.db` gives the same answer, and every number opens the assets behind
it), heavy results are cached on the server, and it is built for estates of about 150,000 assets
and a 600 GB `navi.db`. A model is optional; it only turns plain-English requests into queries or
plans you review, and never produces the findings.

The specialists are grouped by mission. Nine "heroes" keep a codename; the rest go by their job.

| Mission | Specialists |
|---------|-------------|
| Exploited Now | Laelaps · CISA KEV, Fenrir · Attack Paths, MITRE ATT&CK Map, Exposure Score |
| Asset Truth | Linnaeus · Asset Classification, Charon · End of Life, Identity Inventory, Software Inventory, Custom App Discovery, Asset Dossier |
| Coverage | Scan Health, Agent Group Sync |
| Ownership & SLA | Ownership, Exposure Routes, SLA Tracker, Criticality Calibration, Notify & Report |
| Crypto & Certificates | Certania · Certificates, Heimdall · Post-Quantum |
| OT, IoT & Unmanaged | Argos · IoT Discovery |
| AI Exposure | Pythia · AI Inventory |
| Web Apps | Arachne · Web App Report, Web App Dossier |
| Compliance | Compliance Overview, Compliance Drill-down, Audit Authoring |
| Platform | Ensemble Report, Automation Station, Remote Remediation, Tag Removal, Alerts, Dashboard Builder, MCP Routing Reference |

**Run the Ensemble** (formerly "release the hounds") runs every specialist in the background,
reads only, and the **Ensemble Report** summarizes them all. To try it, point it at your synced
database:

```bash
git clone https://github.com/packetchaos/ensemble && cd ensemble/navi-agents
export NAVI_DB_PATH=/path/to/navi.db
export NAVI_ALLOW_WRITES=0   # keep writes off until you're ready
python3 run.py               # then open http://localhost:8000
```

**Coming from The Hounds?** Only the names changed. Agent ids, API routes, the `HOUNDS_*`
environment variables, `hounds.config.json`, the `hounds_mcp.py` MCP server and Tenable tag
categories are unchanged, so existing installs, scripts and dashboards keep working. Some names
moved: Sphinx is now **Briefing**, Covenant is now **Standing Orders**, Argos now names IoT
Discovery (the single-asset deep dive is **Asset Dossier**), and Cerberus, Atlas, Mimir, Anubis,
Chronos, Sirius, Garmr, Orthrus and Argus go by their job names. The full list is in the
Ensemble repo's
[RENAME_REPORT.md](https://github.com/packetchaos/ensemble/blob/main/navi-agents/RENAME_REPORT.md).

## Quickstart (CLI)

navi needs **Python 3.9+** (3.12 recommended) and a Tenable API key pair.

```bash
# 1. Install
pip install navi-pro

# 2. Add your Tenable API keys - you are prompted for them (hidden input), so they never
#    land in your shell history. For automation, set NAVI_ACCESS_KEY / NAVI_SECRET_KEY instead.
navi config keys

# 3. First sync — pulls your Tenable data into navi.db.
#    This is long-running on large tenants; run it on the CLI, not through MCP.
navi config update full
```

Then start exploring and acting:

```bash
# See what navi sees
navi explore info assets
navi explore data query "select ip_address, fqdn from assets limit 10;"

# Tag every asset with a CISA KEV finding
navi enrich tag --cisa

# Export risk by business segment (includes ACR + AES)
navi export bytag

# Calibrate criticality for your crown jewels
navi enrich acr --tag "Tier:Production" --mod set --acr 9 --reason business
```

Prefer containers? A `Dockerfile` for the full **navi + navi-mcp** image lives under
[`navi-mcp-suite/`](navi-mcp-suite/) — Ubuntu 24.04, Python 3.12, isolated venv, `navi.db` on a
mounted volume.

## Quickstart (MCP server)

Give any MCP-capable AI safe, deterministic access to navi:

```bash
# Build the image (from the repo root)
docker build -f navi-mcp-suite/Dockerfile -t navi-mcp:latest .

# Store keys + do the first sync into a persistent volume
docker run --rm -it -v navi-data:/data navi-mcp:latest navi config keys   # prompts for the keys
docker run --rm -v navi-data:/data navi-mcp:latest navi config update full

# Serve over HTTP on :8000
docker run -d -p 8000:8000 -v navi-data:/data navi-mcp:latest
```

### Environment variables

**Core runtime** — where the server finds navi and its data:

| Variable | Purpose |
|----------|---------|
| `NAVI_WORKDIR` | Where `navi.db` and CSV exports live (mount a volume). |
| `NAVI_BIN` | Absolute path to the `navi` binary. |
| `NAVI_SKILL_DIR` | Unpacked skills, so `navi://skill/...` resources resolve. |

**Capability gates** — every one defaults to *off*; set to `1` to unlock the tools it guards:

| Variable | Unlocks |
|----------|---------|
| `NAVI_MCP_ALLOW_WRITES` | State-changing tools at all (tagging, ACR, scan, delete). Required before any gate below has effect. |
| `NAVI_EMAIL` | Emailing reports/files (`navi_action_mail`). Second gate on top of writes. |
| `NAVI_REMOTE_CODE_EXECUTION` | Remote command & file push over SSH (`navi_action_push`). Second gate on top of writes. |

**Integration keys** — for the agent and delivery layers:

| Variable | Purpose |
|----------|---------|
| `ANTHROPIC_API_KEY` | Powers the Claude-driven orchestration layer and navi Ensemble's natural-language features. |
| `RESEND_API_KEY` | [Resend](https://resend.com) key for emailing reports without an SMTP server (see [RESEND_SETUP.md](RESEND_SETUP.md)). |
| `HOUNDS_FROM` | Verified sender address for emailed reports (name kept from The Hounds so existing configs work). |

> Tenable API keys are **not** environment variables at runtime — set them once into the mounted
> volume with `navi config keys` (it prompts; `NAVI_ACCESS_KEY` / `NAVI_SECRET_KEY` are read only
> by that one command) so they live in `navi.db`, never in the process environment or an image layer.

### Security and encryption

Every secret navi keeps in `navi.db` is encrypted at rest with **AES-256-GCM**:

| Secret | Set with | Stored in |
|--------|----------|-----------|
| Tenable access and secret keys | `navi config keys` | `keys` table |
| Resend API key | `navi config resend` | `resend` table |
| SMTP mailbox password | `navi config smtp` | `smtp` table |
| SSH service-account password and private key path | `navi config ssh` | `ssh` table |

**How it works**

- Each value gets a fresh random 12-byte nonce and is stored as `enc:v2:<base64>`. GCM's
  authentication tag means a tampered value fails to decrypt instead of producing garbage.
- Each value is bound to its table and column, so values can't be swapped between fields
  (for example an SSH password pasted into the API key column) without decryption failing.
- The AES-256 key is derived from a 32-byte master key with HKDF-SHA256. The master key is
  never written to `navi.db`, so a copied, shared or backed-up database does not expose working
  credentials. Values are decrypted only in memory, at the moment navi needs them.

**Where the master key lives** (first match wins):

| Source | When to use it |
|--------|----------------|
| `NAVI_ENCRYPTION_KEY` | A 32-byte key (urlsafe base64) in the environment, for CI or secret managers. Generate one with `python -c "import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"`. |
| `NAVI_KEY_FILE` | Path to a key file. The Docker images set this to a file on the data volume. |
| `~/.navi/navi.key` | Default. Created automatically (mode 600) the first time a secret is saved. |

Treat the master key like a password: anyone with both it and `navi.db` can read the secrets.
Back it up, keep it out of source control, and for Docker consider mounting it on a separate
volume from `navi.db`. If it is lost, re-enter the secrets with `navi config keys`,
`navi config resend`, `navi config smtp` and `navi config ssh`.

**Changing the master key**

`navi config rotate_master_key` re-encrypts every stored secret (Tenable keys, Resend, SMTP and
SSH) under a new master key, so nothing has to be re-entered. It decrypts everything with the
current key first and rewrites `navi.db` in a single transaction, so if any secret can't be
decrypted, or anything fails, nothing is changed. Run it from the folder that holds your `navi.db`.

1. **Back up the database**, so you can roll back: `cp navi.db navi.db.bak`
2. **Run the command** that matches where your key lives:
   - *Default key file (`~/.navi/navi.key`) or `NAVI_KEY_FILE`:*
     ```bash
     navi config rotate_master_key
     ```
     navi generates a new random key, writes it to the key file (mode 600), and keeps the old one
     beside it as `navi.key.old`.
   - *`NAVI_ENCRYPTION_KEY`:* navi can't change your environment, so supply the new key in
     `NAVI_NEW_ENCRYPTION_KEY`, or leave it unset and navi prints a generated one:
     ```bash
     export NAVI_NEW_ENCRYPTION_KEY=$(python -c "import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())")
     navi config rotate_master_key
     export NAVI_ENCRYPTION_KEY=$NAVI_NEW_ENCRYPTION_KEY && unset NAVI_NEW_ENCRYPTION_KEY
     ```
     Update your secret manager and every place navi runs with the new key before the next navi
     command.
3. **Check that it works.** `navi explore info status` should show your Tenable container.
4. **Clean up** once everything works: `rm ~/.navi/navi.key.old navi.db.bak`. To roll back
   instead, restore `navi.db.bak` and move `navi.key.old` back to `navi.key`.

Add `-yes` to skip the confirmation prompt in scripts.

If the current key is already lost, the command can't decrypt anything and stops. In that case,
move the old key file aside and re-enter the secrets with `navi config keys`, `navi config resend`,
`navi config smtp` and `navi config ssh`.

*Docker:* the images keep the key at `/data/.navi/navi.key` on the data volume, so run the command
inside the container (`docker exec -it <container> navi config rotate_master_key`) and the new key
stays on the volume.

Change the key if you think it, or a copy of `navi.db` together with it, has been exposed. In that
case also rotate the secrets themselves (for example with `navi action rotate` for Tenable keys),
since anyone holding the old key and database could already read them.

**Upgrading from older versions.** Secrets saved by older navi versions (plaintext, or the
earlier Fernet/AES-128 `enc:v1:` format) are still read, and are re-encrypted with AES-256-GCM in
place the first time navi uses them. Existing key files keep working.

**What is not covered.** `navi config ssh` stores the *path* to your private key, not the key
itself, so protect the key file with a passphrase and `chmod 600`. `RESEND_API_KEY` and
`NAVI_ENCRYPTION_KEY` set in the environment are read as-is and are never written to `navi.db`.

### The write-gate

Reads are always safe. Anything that changes state is **double-guarded**: the server must be
started with `NAVI_MCP_ALLOW_WRITES=1`, *and* each write call must pass `confirm=True`. The two
most sensitive actions raise the bar further — emailing (`NAVI_EMAIL=1`) and remote command
execution (`NAVI_REMOTE_CODE_EXECUTION=1`) each need their own dedicated flag on top of the
write-gate. An agent can look all day; it can only *act* when you've explicitly let it.

## Skills

Skills are the connective tissue between an AI and the engine — they encode the correct way to
use each part of navi so the model orchestrates expert workflows instead of guessing at flags.

| Skill | Covers |
|-------|--------|
| `navi` | Router + natural-language index into everything below |
| `navi-core` | Install, API keys, sync, `navi.db` schema, scale tuning |
| `navi-mcp` | Conventions for driving navi through the MCP tools |
| `navi-explore` | Querying and searching your data |
| `navi-enrich` | Asset tagging (plugin, CVE, CPE, KEV, SQL, and more) |
| `navi-acr` | Asset Criticality Rating calibration for Tenable One |
| `navi-export` | CSV exports, including risk-by-tag with ACR + AES |
| `navi-scan` | Create, launch, stop, and evaluate scans |
| `navi-was` | Web Application Scanning (DAST) |
| `navi-action` | Delete, rotate keys, encrypt, cancel exports |
| `navi-mail` / `navi-remote-exec` | Emailing reports and remediation push (double-gated) |
| `navi-troubleshooting` | Fixing sync errors, DB locks, empty results |
| `the-hounds` | Playbook for the navi Ensemble specialists (skill name kept from The Hounds) |

## What navi works with

Tenable Vulnerability Management (Tenable.io), Tenable One / Exposure Management, and Tenable WAS.
navi is battle-tested at scale — it has ingested tenants with **1.5M+ assets and 160M+
vulnerabilities** into `navi.db`, with plugin queries returning in seconds. FedRAMP tenants are
supported via URL configuration.

## Documentation

- **[Wiki](https://github.com/packetchaos/navi/wiki)** — full command reference and guides
- **[DeepWiki](https://deepwiki.com/packetchaos/navi)** — ask questions about the codebase
- **[PUSH.md](PUSH.md)** — remote command & file execution over SSH
- **[RESEND_SETUP.md](RESEND_SETUP.md)** — one-time email setup
- **[navi Ensemble](https://github.com/packetchaos/ensemble)** — the specialist agents and console

Troubleshooting (Docker memory, DB locks, key checks, scale tuning) now lives in the
[Wiki](https://github.com/packetchaos/navi/wiki) so this page stays focused.

## License

navi is released under the **MIT License**. See [LICENSE](LICENSE).
