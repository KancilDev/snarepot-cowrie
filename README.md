# 🇲🇾 SnarePot Cowrie

**A Malaysian-persona SSH honeypot with an LLM-powered threat-intelligence pipeline.**

SnarePot takes [Cowrie](https://cowrie.org) — the classic medium-interaction SSH/Telnet honeypot — and turns it into `kl-prod-app-02`, a convincing "production server" at a fictional Kuala Lumpur company: Malay-language login banners, realistic users (`deploy`, `backup-ops`, `audit`), decoy files, bash history, and an LLM backend that improvises shell responses in character.

Every attacker session is automatically analyzed and enriched: ML severity scoring, MITRE ATT&CK mapping, an LLM-written analyst report, and STIX 2.1 indicators pushed into a TAXII collection — ready to browse in OpenCTI.

```
attacker ──SSH──▶ Cowrie (persona: kl-prod-app-02)
                      │
                      ▼ cowrie.json
              threat-intel/pipeline.py
                      │
        ┌─────────────┼──────────────┐
        ▼             ▼              ▼
  ML severity   MITRE ATT&CK    ILMU LLM analyst
        └─────────────┼──────────────┘
                      ▼
          STIX 2.1 bundle → TAXII → OpenCTI
```

---

## ✨ What's in the box

| Piece | What it does |
|---|---|
| [`apply_malaysian_persona.sh`](apply_malaysian_persona.sh) | One-shot installer: backs up your Cowrie, installs banners, userdb, decoy home dirs, merges the `[llm]` config |
| [`files/`](files/) | Honeypot persona: `/etc/motd`, `/etc/issue`, `passwd`, `userdb.txt`, decoy `deploy` home directory (bash history, `.env` lures, dud SSH key) |
| [`threat-intel/pipeline.py`](threat-intel/pipeline.py) | Tails `cowrie.json`, aggregates per source IP, scores severity, maps to ATT&CK, asks the LLM for an analyst write-up, publishes STIX to TAXII |
| [`threat-intel/taxii_ingest_connector.py`](threat-intel/taxii_ingest_connector.py) | Feeds TAXII indicators into OpenCTI |
| [`systemd/`](systemd/) | Unit files for the pipeline, TAXII server, OpenCTI platform/worker/connector |
| [`VPS_DEPLOYMENT_PLAN.md`](VPS_DEPLOYMENT_PLAN.md) | The deep-dive: hardening checklist, port-22 via authbind, WireGuard admin plane, VPS sizing |

---

## 🚀 Quick start

> Tested on Ubuntu 24.04 with Cowrie 3.1.x installed at `/home/cowrie/cowrie`.
> New to Cowrie? Follow the [official install docs](https://docs.cowrie.org/) first.

### 1. Install Cowrie

```bash
sudo adduser --disabled-password cowrie
sudo -u cowrie git clone https://github.com/cowrie/cowrie /home/cowrie/cowrie
cd /home/cowrie/cowrie
sudo -u cowrie virtualenv cowrie-env
sudo -u cowrie ./cowrie-env/bin/pip install -r requirements.txt
```

### 2. Apply the Malaysian persona

```bash
git clone https://github.com/KancilDev/snarepot-cowrie.git
cd snarepot-cowrie
sudo bash apply_malaysian_persona.sh
sudo systemctl restart cowrie
```

That's it — your honeypot now answers as `kl-prod-app-02`. Try it:

```bash
ssh -p 2222 root@localhost   # password: anything except root/admin/toor/123456/P@ssw0rd
```

Why those exceptions? The [`userdb.txt`](files/userdb.txt) denies the passwords every bot tries first, so logged sessions are *real* attacker behavior, not dictionary-hit noise. (Note: in Cowrie's `userdb.txt` syntax, `!` means *deny*.)

### 3. Get an LLM key (optional but recommended)

The persona shell and the analyst reports use an LLM API. Set your key without committing it:

```bash
cp threat-intel/.env.example threat-intel/.env
# edit threat-intel/.env:
#   ILMU_API_KEY=sk-...
```

`.env` is gitignored — the real key never leaves your machine.

### 4. Run the threat-intel pipeline

```bash
sudo -u cowrie /home/cowrie/cowrie/cowrie-env/bin/pip install python-dotenv stix2
sudo cp systemd/cowrie-threat-pipeline.service /etc/systemd/system/
sudo systemctl enable --now cowrie-threat-pipeline
```

Watch it work while you poke the honeypot:

```bash
journalctl -u cowrie-threat-pipeline -f
```

Every attacker session gets scored (ML severity), mapped (MITRE ATT&CK), summarized (LLM), and shipped as a STIX bundle.

### 5. Full stack (optional)

To see indicators in a UI, bring up the TAXII server + OpenCTI — unit files are in [`systemd/`](systemd/), and [`VPS_DEPLOYMENT_PLAN.md`](VPS_DEPLOYMENT_PLAN.md) walks through the whole architecture, including taking the honeypot from loopback to a real internet-facing VPS safely.

---

## ⚠️ Before you expose this to the internet

- **Keep admin SSH separate.** Honeypot on 22, your real SSH on a high port, key-only. The deployment plan's WireGuard admin-plane design explains why.
- **Egress filtering.** Attackers will `wget` malware — decide what you allow outbound *before* they do.
- **Legality.** Running a honeypot is legal in most places, but you're handling attacker data; check your local rules.
- **Rotate anything real.** All files in `files/` are decoys — make sure none of your *actual* credentials look like them.

---

Honeypot responsibly. 🪤
