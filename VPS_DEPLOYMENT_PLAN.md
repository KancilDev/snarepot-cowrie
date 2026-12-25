# Cowrie Malaysian-Persona Honeypot — VPS Deployment Plan

**Goal:** take the stack that works on your Kubuntu laptop (Cowrie + Malaysian persona +
ML/LLM threat-intel pipeline + STIX/TAXII + OpenCTI) and run it for real on internet-facing
VPSes, realistic enough that mass scanners, SSH botnets and operator-driven AI tools
(e.g. ARTEX) interact with it as if it were a genuine `kl-prod-app-02` production server
in Kuala Lumpur.

**Sources used:** your repo (`files/`, `threat-intel/`, `systemd/`, `apply_malaysian_persona.sh`),
Cowrie 3.1.13 docs (docs.cowrie.org), the authoritative `cowrie.cfg.dist`
(github.com/cowrie/cowrie/blob/main/src/cowrie/data/etc/cowrie.cfg.dist), Cowrie source
(`cowrie/core/auth.py`, `cowrie/llm/llm.py`), honeydet signature corpus
(github.com/referefref/honeydet), HASSH (github.com/salesforce/hassh), OpenCTI deployment
docs (docs.opencti.io), and VPS provider pages (Shinjiru, IP ServerOne, Vultr region API).

---

## 0. What you have today (verified by reading your repo)

```
KUBUNTU LAPTOP (working today)
┌──────────────────────────────────────────────────────────────┐
│ cowrie user: /home/cowrie/cowrie  (port 2222, persona applied)│
│ medallion TAXII  127.0.0.1:5000   (cowrie-env)               │
│ pipeline.py      tails cowrie.json → ML + ATT&CK + ILMU LLM   │
│                  → STIX bundle → TAXII push                  │
│ OpenCTI 127.0.0.1:4000 (source build) + worker + MinIO       │
│ OpenSearch (docker) + RabbitMQ + Redis                        │
│ taxii_ingest_connector.py  TAXII → OpenCTI                    │
└──────────────────────────────────────────────────────────────┘
```

Everything above is bound to loopback and to your local username/IP. On a VPS the
**differences that matter** are:

| Aspect | Laptop (today) | VPS (target) |
|---|---|---|
| Exposure | 127.0.0.1 only | Cowrie on real port **22/23**, internet-facing |
| Admin SSH | your desktop user | dedicated `deploy` user, key-only, port 2202, fail2ban |
| Admin plane | same machine | **separate VPS** reached over WireGuard |
| Cowrie port | 2222 | 22 via **authbind** (or iptables REDIRECT) |
| Systemd units | `User=asfandyar`, `/opt/...` local paths | `User=cowrie` / `User=deploy`, fresh paths |
| Secrets | local `.env`, OpenCTI token | **new** TAXII password + OpenCTI token; rotate ILMU key |
| Backend | `shell` (or `llm`?) | `llm` first, then **Backend Pool** (real VMs) for max realism |
| Traffic | your own tests | botnets within hours; abuse/egress rules apply |

---

## 1. Critical findings — fix these BEFORE deploying

These came out of reading your files against the Cowrie source code. All are cheap
fixes now, painful later.

### 1.1 `userdb.txt`: your comment has the semantics inverted
Cowrie source (`cowrie/core/auth.py`): a `!` prefix on the password field **denies**
that password. `*` = match anything. First matching line wins.

Your file says *"‘!’ berarti login berjaya"* (means login succeeds) — it's the
opposite. Your actual current policy is: `root/root`, `root/admin`, `root/toor`,
`root/123456`, `root/P@ssw0rd` are **denied**, and every **other** password for
`root` **succeeds** (because of the `root:x:*` lines).

That accidental policy is *almost* good — but see next finding.

### 1.2 `root:x:*` is the classic Cowrie fingerprint
honeydet's trivial honeypot test is literally *"root + a random password succeeds"*
— that is the **Cowrie default userdb** (`root:x:!root`, `root:x:!123456`,
`root:x:!/honeypot/i`, `root:x:*`). Your file reproduces that tell for `root`,
`backup-ops`, `deploy` and `audit`.

**Fix (choose one):**
- **(a) AuthRandom (recommended):** let each source IP fail a random 2–5 attempts
  before succeeding — mimics a real brute-force compromise pattern:
  ```ini
  [honeypot]
  auth_class = AuthRandom
  auth_class_parameters = 2, 5, 10
  ```
- **(b) Specific weak passwords only** (no `*` lines) — bots that guess
  `deploy/deploy123` get in, everything else fails, exactly like a real box with
  one weak account:
  ```
  root:x:!root
  root:x:!123456
  root:x:!/honeypot/i
  deploy:x:deploy123
  deploy:x:Deploy@2024
  backup-ops:x:sandaran01
  test:x:test
  ubuntu:x:ubuntu
  ```

### 1.3 The `[llm]` section is inert unless you set `backend = llm`
Your `files/cowrie.cfg.persona` configures `[llm]` but never sets
`[honeypot] backend = llm`. The backend default is `shell`; the LLM is only used
when you explicitly switch. Verify your local `cowrie.cfg` — if LLM answers were
appearing locally you have it set; carry it to the VPS.

Note: `backend` is **one of** `shell` / `llm` / `proxy` — mutually exclusive. The
**Backend Pool requires `backend = proxy`**, and then the LLM shell is not used
(attacker lands in a real VM; your pipeline's LLM *analysis* is unaffected — it's
separate code). Plan: launch with `llm`, upgrade to the pool in Phase 5.

### 1.4 Your decoy files under `/home/deploy` are invisible on a default install
Cowrie only serves file contents for paths **that already exist in `fs.pickle`**.
`honeyfs`/`contents_path` overrides *replace content of existing entries* — they do
not create paths. The bundled pickle is an **old Debian** image containing
`/home/phil` (a documented Cowrie tell), **not** `/home/deploy`.

So today, `ls /home` shows `phil`, and `cat /home/deploy/.env` fails — your whole
decoy-home lure (`.env` with DB creds, `.bash_history`, fake ssh key) never renders.
Fix in Phase 2.6 with `fsctl` (edit pickle: rename `phil`, add `/home/deploy`,
`/home/backup-ops`, `/opt/aplikasi`, `/opt/skrip`, …).

### 1.5 On a pip install you must set `contents_path` explicitly
`honeyfs/` in the state directory is a *source-checkout* convention. With the
recommended pip install, set:
```ini
[honeypot]
contents_path = /home/cowrie/cowrie/honeyfs
```
(your `apply_malaysian_persona.sh` already stages files into that path — keep it,
just add the config key so Cowrie actually reads them).

### 1.6 Default cipher/MAC list is an anachronism
Cowrie's defaults advertise `3des-cbc`, `cast128-cbc`, `hmac-md5`, `hmac-sha1` —
algorithms a real Ubuntu 24.04 OpenSSH never offers (it offers chacha20-poly1305 and
AES-GCM, which Twisted Conch cannot do). Restrict to what Cowrie *can* do while
remaining plausible:
```ini
[ssh]
ciphers = aes128-ctr,aes192-ctr,aes256-ctr
macs = hmac-sha2-256,hmac-sha2-512
```
(Banner↔algorithms consistency is honeydet signature #2266.)

### 1.7 Kernel build string format is wrong for Ubuntu
Real noble format is `#<abi>-Ubuntu SMP PREEMPT_DYNAMIC <date>`. Your persona has
Debian-ish `#1 SMP PREEMPT_DYNAMIC SMP AUSTRALIA …`. Use e.g.:
```ini
[shell]
kernel_version = 6.8.0-49-generic
kernel_build_string = #49-Ubuntu SMP PREEMPT_DYNAMIC Wed Jan 15 22:14:07 UTC 2025
```
Verify the exact string against a real Ubuntu 24.04 machine (`uname -v`) — you
have Docker/KVM locally, harvest it (Phase 4).

### 1.8 Small repo issues for the VPS
- `systemd/opencti-taxii-ingest.service` has `User=asfandyar` and hardcoded paths —
  adapted units in Appendix A.
- The connector reads `config.yml` **next to the script**; your repo file is named
  `taxii-ingest-config.yml` — deploy it as `/opt/threat-intel/config.yml`.
- `medallion_config.json` (in `/home/cowrie/cowrie/taxii_server/` locally) is **not
  in the repo** — copy it to the backend VPS manually (template in Appendix B).
- `.env` contains live secrets (fine, it's gitignored) — generate a **new**
  `TAXII_PASS` for the VPS and consider rotating the ILMU key.
- `apply_malaysian_persona.sh` uses `sudo -A`; run with plain `sudo` on the VPS.

---

## 2. Target architecture

**Two boxes, split planes** (recommended; single-box variant at the end of this section):

```
                 INTERNET
                    │  port 22/23 only
                    ▼
┌─────────────────────────────────────┐      WireGuard (UDP 51820)
│ SENSOR VPS  (Malaysia, e.g. Shinjiru)│      10.7.0.2 ⇄ 10.7.0.1
│  Ubuntu 24.04                       │───────────────────────────┐
│  real sshd :2202 (key-only, you)    │                           │
│  Cowrie :22 (authbind) + :23 telnet │  STIX push (HTTP :5000)   │
│  backend = llm  →  Phase 5: pool    │                           ▼
│  pipeline.py  (tails cowrie.json,   │  ┌──────────────────────────────────┐
│   ML severity + ATT&CK + ILMU LLM,  │  │ BACKEND VPS (any region, 16 GB)  │
│   → STIX 2.1 bundle)                │  │  Ubuntu 24.04 + Docker           │
│  honeyfs + fs.pickle (MY persona)   │  │  OpenCTI (compose, 127.0.0.1)    │
│  /var/lib/cowrie/{downloads,tty}    │  │  OpenSearch/ES, RabbitMQ, Redis, │
└─────────────────────────────────────┘  │  MinIO/S3, worker                │                                          │  medallion TAXII :5000 (WG only)│
        you ──ssh tunnel / WG──► backend  │  taxii_ingest_connector          │
                                          └──────────────────────────────────┘
```

**Why split:**
- **Isolation** — the exposed attack surface shares nothing with the intel platform;
  a Cowrie exploit never sees the OpenCTI token, ES, or your admin keys.
- **Blast radius** — if the sensor IP gets null-routed/suspended over abuse or DDoS
  (real risk, see Phase 0), your data platform and history survive.
- **Persona** — the MY IP hosts *only* the fake SSH endpoint. No real banners, TLS
  certs or PTR hints of an admin plane.
- **Cost** — sensor is tiny unless you run the Backend Pool on it.

**Sizing:**

| Box | Phase ≤4 (llm backend) | Phase 5 (pool on sensor) |
|---|---|---|
| Sensor (MY) | 1–2 GB / 1 vCPU / 25 GB | **4 GB / 2 vCPU / 50 GB** (2–3 guests × 1 GB) |
| Backend | 4 vCPU / **16 GB** / 100 GB SSD | same |

OpenCTI's official requirements: OpenSearch ≥8 GB, OpenCTI core ≥8 GB, Redis ≥1 GB,
RabbitMQ ≥512 MB, MinIO ≥128 MB. A 16 GB node with ES heap 4–6 GB + Node heap ~4 GB
is the practical minimum; 8 GB is *not* recommended (OOM under load). If you keep the
pool off-sensor, the sensor stays at 1–2 GB.

**Single-box variant (budget):** one 16 GB VPS runs everything; firewall so only
22/23 + admin-port-from-your-IP are open, all backend ports on loopback. Works, but
you lose the isolation arguments above and the MY-IP-only-persona property.

---

# PHASE 0 — Buy and prepare the VPSes

## 0.1 Sensor provider (Malaysian IP)

| Provider | Notes |
|---|---|
| **Shinjiru (MY, KVM)** — recommended | 1–8 GB KVM plans (~USD 12–39/mo), MY datacenter, "unmetered" 1 Gbps. AUP does **not** prohibit honeypots; caveats: $100 abuse-admin fee if your IP blacklists their range; DDoS policy = null-route 24–48 h, then $100, then suspension (3 strikes). Open a ticket telling support you run a passive SSH honeypot for research. |
| IP ServerOne (MY, Cyberjaya Tier III) | Solid local enterprise option, sales contact. |
| Exabytes (MY) | Mainstream, stricter AUP; fine for passive honeypot. |
| AWS/Azure MY region | MY-geolocated but instantly recognizable cloud ASN — harms the "SME server" persona. |
| Vultr/Hetzner | No MY region at all (verified). Use only for the backend box. |

Before committing to the IP:
- Check geolocation in **MaxMind GeoLite + IP2Location** (fresh provider ranges
  sometimes resolve to US/SG until corrected — ask the provider to fix).
- Ask the provider to set a **boring custom PTR** (e.g.
  `static-ip-103-42-19-x.kl-svrs.example.my`). Default `vps-1234.provider.com`
  PTRs scream VPS to human operators.
- OS image: **Ubuntu Server 24.04 LTS** (matches your persona exactly).

## 0.2 Backend provider
Any region, since it's never internet-visible. A 4 vCPU/16 GB/100 GB instance
(Hetzner CX42-class, ~EUR 25/mo, or a MY 16 GB box if you want geo-consistency).

## 0.3 Legal/ethical posture (do this before day 1)
- Your banner already cites Akta 563/588 and MyCERT — good. Keep the honeypot
  **strictly passive**: never attack back, never scan from the sensor, never relay.
- Restrict outbound egress from the honeypot (Phase 3.4) — Cowrie *will* fetch
  attacker-specified URLs, so malware lands in `var/lib/cowrie/downloads/`. Rate-limit
  it, keep permissions tight, consider submitting hashes to URLhaus/MalwareBazaar via
  Cowrie's output plugins (opt-in, public).
- Honeypots hold captured credentials of third parties — handle per Malaysia PDPA
  common-sense: store, don't republish raw secrets.
- Tell your provider what you're running (avoids panic abuse-desk shutdowns).

---

# PHASE 1 — Base hardening (both boxes)

Run on sensor and backend.

```bash
# 1. Update
sudo apt update && sudo apt full-upgrade -y
sudo timedatectl set-timezone Asia/Kuala_Lumpur     # sensor (matches persona)
sudo hostnamectl set-hostname kl-prod-app-02        # sensor only

# 2. Admin user (not 'asfandyar', not root)
sudo adduser --disabled-password --gecos "" deploy
sudo install -d -m 700 -o deploy -g deploy /home/deploy/.ssh
sudo bash -c 'cat your_pubkey > /home/deploy/.ssh/authorized_keys'
sudo chown deploy:deploy /home/deploy/.ssh/authorized_keys
sudo usermod -aG sudo deploy

# 3. Real sshd: key-only, off port 22, no root
sudo sed -i 's/^#\?Port .*/Port 2202/' /etc/ssh/sshd_config
cat <<EOF | sudo tee -a /etc/ssh/sshd_config
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers deploy
EOF
sudo systemctl restart ssh
# (Ubuntu 24.04 uses ssh.socket — if the port doesn't change:
#  sudo systemctl disable --now ssh.socket && sudo systemctl enable --now ssh)

# 4. Firewall
sudo ufw default deny incoming
sudo ufw default allow outgoing
```

Sensor-specific rules:
```bash
sudo ufw allow 22/tcp  comment 'cowrie SSH honeypot (public)'
sudo ufw allow 23/tcp  comment 'cowrie telnet honeypot (public)'
sudo ufw allow from <YOUR_HOME_OR_WG_IP> to any port 2202 proto tcp comment 'admin ssh'
sudo ufw allow 51820/udp comment 'wireguard'
sudo ufw enable
```

Backend-specific rules:
```bash
sudo ufw allow from <YOUR_HOME_IP> to any port 2202 proto tcp comment 'admin ssh'
sudo ufw allow 51820/udp comment 'wireguard'
# nothing else — OpenCTI etc. all bind to loopback/WireGuard
sudo ufw enable
```

```bash
# 5. fail2ban on the REAL sshd only (never port 22!)
sudo apt install -y fail2ban
sudo tee /etc/fail2ban/jail.local <<'EOF'
[sshd]
port = 2202
ignoreip = 127.0.0.1/8 ::1 10.7.0.0/24 <YOUR_HOME_IP>
maxretry = 3
bantime = 1h
EOF
sudo systemctl enable --now fail2ban

# 6. Hygiene
sudo apt install -y unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades
```

## 1.1 WireGuard sensor ⇄ backend
Backend = server (10.7.0.1), sensor = client (10.7.0.2). This carries the STIX push
and your dashboard access; the proxy↔pool protocol note in the Cowrie docs
(unencrypted) is another reason to keep it on a private tunnel if you ever split pool.

Backend:
```bash
sudo apt install -y wireguard
wg genkey | sudo tee /etc/wireguard/server.key | wg pubkey | sudo tee /etc/wireguard/server.pub
sudo tee /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.7.0.1/24
ListenPort = 51820
PrivateKey = $(sudo cat /etc/wireguard/server.key)
[Peer]   # sensor
PublicKey = <SENSOR_PUBKEY>
AllowedIPs = 10.7.0.2/32
EOF
sudo systemctl enable --now wg-quick@wg0
```
Sensor:
```bash
sudo apt install -y wireguard
wg genkey | sudo tee /etc/wireguard/sensor.key | wg pubkey | sudo tee /etc/wireguard/sensor.pub
sudo tee /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.7.0.2/24
PrivateKey = $(sudo cat /etc/wireguard/sensor.key)
[Peer]
PublicKey = <BACKEND_PUBKEY>
Endpoint = <BACKEND_PUBLIC_IP>:51820
AllowedIPs = 10.7.0.0/24
PersistentKeepalive = 25
EOF
sudo systemctl enable --now wg-quick@wg0
ping 10.7.0.1   # verify
```

---

# PHASE 2 — Sensor: install Cowrie + persona + realism

## 2.1 System deps and the cowrie user
```bash
sudo apt install -y python3-pip python3-venv libssl-dev libffi-dev \
                    build-essential libpython3-dev python3-minimal authbind git
sudo adduser --disabled-password --gecos "" cowrie
```

## 2.2 Install Cowrie (pip, operator path — state dir = /home/cowrie/cowrie)
Keeping the state directory at `/home/cowrie/cowrie` means **your existing
`apply_malaysian_persona.sh` and paths keep working unchanged**.

```bash
sudo -u cowrie bash
mkdir ~/cowrie && cd ~/cowrie
python3 -m venv cowrie-env
source cowrie-env/bin/activate
pip install --upgrade pip
pip install cowrie                 # add 'cowrie[pool]' later in Phase 5
cowrie init                         # writes etc/cowrie.cfg + var/ skeleton
cowrie start && cowrie stop         # first start generates host keys
exit
```
Fresh host keys are generated on first start — **never copy keys** from your laptop
or any public repo; reused host keys are a classic internet-wide honeypot detector
(Shodan/Censys key clustering).

## 2.3 Bring in your repo
```bash
sudo -u deploy git clone <your-setup-cowrie-repo> /home/deploy/setup-cowrie
# or from your laptop: rsync -av --exclude .git ./ deploy@sensor:/home/deploy/setup-cowrie/
```

## 2.4 Persona config — additions for the VPS
Append to `files/cowrie.cfg.persona` (or merge by hand into
`/home/cowrie/cowrie/etc/cowrie.cfg`) — this is your existing file plus the fixes
from Section 1:

```ini
[honeypot]
hostname = kl-prod-app-02
timezone = Asia/Kuala_Lumpur
backend = llm                      # FIX 1.3 — [llm] is inert without this
contents_path = /home/cowrie/cowrie/honeyfs   # FIX 1.5 — pip installs need this
auth_class = AuthRandom            # FIX 1.2 (or option b in userdb)
auth_class_parameters = 2, 5, 10
sensor_name = cowrie-kl-prod-app-02
logtype = rotating

[ssh]
version = SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5
listen_endpoints = tcp:22:interface=0.0.0.0      # real port (Phase 3)
ciphers = aes128-ctr,aes192-ctr,aes256-ctr       # FIX 1.6
macs = hmac-sha2-256,hmac-sha2-512

[telnet]
enabled = true
listen_endpoints = tcp:23:interface=0.0.0.0

[shell]
kernel_version = 6.8.0-49-generic
kernel_build_string = #49-Ubuntu SMP PREEMPT_DYNAMIC Wed Jan 15 22:14:07 UTC 2025
ssh_version = OpenSSH_9.6p1, OpenSSL 3.0.13 30 Jan 2024
filesystem = var/lib/cowrie/fs.pickle             # custom pickle (Phase 2.6)

[llm]
api_key = ${ILMU_API_KEY}
model = ilmu-glm-5.3
host = https://api.ilmu.ai
path = /v1/chat/completions
max_tokens = 500
temperature = 0.7
debug = false                       # FIX: debug=true logs full prompts/answers
system_prompt = <your existing Malay system prompt>
system_prompt_exec = <your existing exec prompt>
rate_limit_enabled = true           # cost control: 20 cmds/min/IP
rate_limit_requests = 20
rate_limit_window = 60
```

Notes:
- Ubuntu 24.04 ships `OpenSSH_9.6p1 Ubuntu-3ubuntu13.x` — pick a real patch level
  (not necessarily the newest; a slightly stale one is plausible for a production box).
- The `[ssh] version` string must start with `SSH-2.0-`.
- Keep `[llm] system_prompt` as you wrote it — verified valid options.

## 2.5 Apply the persona
```bash
cd /home/deploy/setup-cowrie
sudo bash apply_malaysian_persona.sh
```
Your script already: backs up, installs banners/userdb/honeyfs, merges persona into
`cowrie.cfg`, fixes ownership. With `AuthRandom` you can drop the `*:x:*` lines from
`userdb.txt` (or keep option (b) passwords — see 1.2).

## 2.6 Fix the filesystem pickle (make the decoys actually visible)
The bundled pickle is an old Debian tree with `/home/phil`. Two levels of effort:

**Minimum (fsctl edits):**
```bash
sudo -u cowrie bash; cd ~/cowrie; source cowrie-env/bin/activate
# export the bundled pickle so we can edit it
python -c "from cowrie.core.resources import read_data_bytes; \
    open('var/lib/cowrie/fs.pickle','wb').write(read_data_bytes('fs.pickle'))"

# stage your decoy tree (reuse the files from the repo)
mkdir -p /tmp/staged/home/deploy/.ssh /tmp/staged/etc /tmp/staged/opt/skrip
# copy your staged files into /tmp/staged at their target paths
#   (etc/motd, etc/issue, home/deploy/.bashrc, home/deploy/.env, ...)

# bulk-embed the staged tree, then clean up the 'phil' tell
fsctl var/lib/cowrie/fs.pickle "embed /tmp/staged"
fsctl var/lib/cowrie/fs.pickle "mv /home/phil /home/aminah"
fsctl var/lib/cowrie/fs.pickle   # interactive: 'help' lists all commands
#   verify: ls /home, ls /home/deploy, cat /home/deploy/.env
exit
```
Rename `phil` to something matching your persona (e.g. `aminah`, referenced in your
`.bash_history` as `admin.aminah`), and make ownerships consistent with your staged
`/etc/passwd` (`deploy` = 1002, `backup-ops` = 1001, `audit` = 1003).

**Better (build from a real Ubuntu 24.04 tree):** run an Ubuntu 24.04 container/VM
once, export its rootfs, and build the pickle from it — then `embed` your decoys on
top:
```bash
docker run -d --name noble ubuntu:24.04 sleep infinity
docker export noble | tar -x -C /tmp/noble-root
createfs -l /tmp/noble-root -d 6 -o var/lib/cowrie/fs.pickle
fsctl var/lib/cowrie/fs.pickle "embed /tmp/staged"
```

**Contents path:** your honeyfs files (motd, issue, passwd, group, decoy homes)
override pickle content at matching paths — with 1.5's `contents_path` set, and the
pickle entries existing (2.6), everything finally renders.

## 2.7 txtcmds overrides (high-value, cheap)
Default text-command outputs are stale-Debian (`busybox` reports 2012, `df -h`
errors on some versions, `lscpu` is old). Override per command — file must exist in
the pickle too:
```bash
sudo -u cowrie mkdir -p /home/cowrie/cowrie/txtcmds/usr/bin /home/cowrie/cowrie/txtcmds/bin
# harvest REAL outputs from a real Ubuntu 24.04, e.g.:
docker run --rm ubuntu:24.04 lscpu > /home/cowrie/cowrie/txtcmds/usr/bin/lscpu
docker run --rm ubuntu:24.04 nproc > /home/cowrie/cowrie/txtcmds/usr/bin/nproc
# busybox/df/free/uptime similar
sudo chown -R cowrie:cowrie /home/cowrie/cowrie/txtcmds
```
```ini
[honeypot]
txtcmds_path = /home/cowrie/cowrie/txtcmds
```

## 2.8 Other realism touches
- `boot_offset` (default random 1–90 days at startup) — already sane; leave it.
- `ttylog = true` (default) — keep; replay with `playlog` later.
- Downloads: set `[honeypot] download_limit_size = 10485760` (10 MB) and enable the
  wget/curl rate limits in `[shell]` (`wget_rate_limit_enabled = true`, etc.).
- `ps` output: `[shell] processes = var/lib/cowrie/cmdoutput.json` — harvest a real
  `ps aux` from a fresh noble VM (with your fake nginx/php-fpm/mysql stack mentioned
  in `.bashrc` aliases!) into that JSON.
- Your `.env` decoy with `DB_HOST=10.20.3.11` etc. is great — consider also adding
  pickle entries for `/var/www`, `/opt/aplikasi`, `/opt/skrip/sandaran_harian.sh`
  (your `.bashrc` alias references it; a `cat` should work, not 404).

---

# PHASE 3 — Expose Cowrie on port 22 (+ 23)

## 3.1 authbind (primary, per docs)
```bash
sudo touch /etc/authbind/byport/22 /etc/authbind/byport/23
sudo chown cowrie:cowrie /etc/authbind/byport/22 /etc/authbind/byport/23
sudo chmod 770 /etc/authbind/byport/22 /etc/authbind/byport/23
```
Cowrie must be started with `AUTHBIND_ENABLED=yes` (systemd unit in Appendix A
sets this).

Alternative (fallback): keep Cowrie on 2222/2223 and redirect:
```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
sudo iptables -t nat -A PREROUTING -p tcp --dport 23 -j REDIRECT --to-port 2223
sudo apt install -y iptables-persistent && sudo netfilter-persistent save
```
(Iptables rules don't apply to loopback — test from another host.)

## 3.2 Cowrie systemd unit (sensor)
See Appendix A.1 — includes `Environment=AUTHBIND_ENABLED=yes`, hardening keys, and
restart policy. Enable:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now cowrie
journalctl -u cowrie -f    # expect SSH listening on tcp:22
```

## 3.3 Verify from outside
From your laptop through the internet:
```bash
nc -w2 <SENSOR_IP> 22      # banner: SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5
ssh root@<SENSOR_IP>        # expect: several failures, then success (AuthRandom)
# inside: ls /home ; cat /home/deploy/.env ; uname -a
```

## 3.4 Outbound egress hygiene (sensor)
Cowrie fetches attacker-supplied URLs. Keep it, but bounded:
- wget/curl rate limits + `download_limit_size` (2.8).
- Optional strict mode — ufw outbound allow only 53/123 + WireGuard + the ILMU API
  (forces wget/curl emulation failures — more realistic failures than fake
  successes? no: real servers *can* download; decide based on your risk appetite).
- Never run a mail server on this IP.

---

# PHASE 4 — Realism QA (do this before inviting the world)

1. **Golden master diff:** spin up a real Ubuntu Server 24.04 VM locally; run your
   full attack checklist against both it and the honeypot, and diff:
   `uname -a`, `cat /etc/os-release`, `lsb_release -a`, `df -h`, `free -m`, `ps aux`,
   `cat /etc/passwd`, `cat /etc/issue`, `w`, `last`, `ifconfig`/`ip a`, `ssh -V`,
   `echo $$`, `echo $((6*7))`, `busybox`, `lscpu`.
2. **honeydet self-test** (github.com/referefref/honeydet, 687 signatures — its
   Cowrie set is the exact checklist adversaries use): build it on your laptop and
   scan the sensor from outside, unauthenticated and with credentials. Fix every
   signature that fires. Known checks: old-banner-vs-modern-KEX anachronism,
   non-existent MAC names, "root+random password accepted" (fixed in 1.2),
   `echo $$` expansion, `df -h` binary error, `fe<rand>::` link-local, `Phil
   California` in passwd, hostname `svr04`, port 2222 listening (you're on 22).
3. **Residual tells you cannot fully remove (be honest with yourself):**
   - **HASSH** — the MD5 of the SSH KEXINIT algorithm list. Cowrie/Twisted's set
     differs from genuine OpenSSH (no chacha20-poly1305/AES-GCM, no ETM MACs).
     Mitigation = 1.6 (plausible subset); elimination needs a true OpenSSH
     pass-through, which Cowrie does not do even in pool mode.
   - LLM-backend timing (1–3 s per command; honeydet has timing/close-behavior
     checks) — another reason the Backend Pool is the end-state.
   - The result: automated botnets and most scanners will not notice; a
     determined fingerprinter with honeydet/HASSH can. That is the realistic ceiling
     for any Cowrie deployment.

---

# PHASE 5 — Backend Pool (the "hackers can't tell" upgrade)

The Backend Pool turns Cowrie into a high-interaction honeypot: each attacker IP gets
a **real Ubuntu VM** (fresh per IP, same VM on return for consistency), with guest
networking restricted by a libvirt filter (inbound SSH/Telnet only, outbound ICMP+DNS,
everything else dropped — so attackers cannot download malware *through* your box or
tunnel onward). Change `[honeypot] backend = llm` → `backend = proxy`. Note the LLM
shell is then unused (real shell instead); your pipeline's LLM *analysis* is unaffected.

## 5.1 Can your sensor even run the pool?
- Needs `/dev/kvm` (nested virtualization). Most KVM VPSes **do not expose it** —
  check with `ls -la /dev/kvm` / `kvm-ok`. Shinjiru can confirm per plan.
- Without KVM: `guest_hypervisor = QEMU` (software emulation) works but VM boots take
  tens of seconds and CPU is heavy — 4 GB/2 vCPU minimum, `pool_max_vms = 2`.
- No KVM at all? Either keep `backend = llm` (very decent realism), or host the pool
  on a third box (`pool = remote`) with KVM/dedicated hardware (e.g. Hetzner AX
  dedicated line, real KVM), or run everything on one dedicated server.

## 5.2 Install pool dependencies (sensor)
```bash
sudo apt install -y qemu-system-x86 libvirt-daemon-system libvirt-clients \
                    libvirt-dev virtinst nmap
sudo usermod -aG libvirt cowrie
# /etc/libvirt/qemu.conf:  user = "cowrie" / group = "cowrie"
sudo systemctl restart libvirtd
sudo -u cowrie -H bash -c 'cd ~/cowrie && source cowrie-env/bin/activate && \
    pip install "cowrie[pool]"'
```

## 5.3 Build the base guest image (with your persona baked in!)
The attacker lands in the VM, so the **persona moves inside the image** — this is
where your Malaysian files shine:

1. On a KVM-capable machine (your laptop!):
   ```bash
   sudo qemu-img create -f qcow2 kl-prod-app-02.qcow2 10G
   sudo virt-install --name cowrie-guest --memory 2048 \
        --disk kl-prod-app-02.qcow2 --cdrom ubuntu-24.04-live-server.iso --boot cdrom
   ```
2. Inside the guest:
   - hostname `kl-prod-app-02`, timezone Asia/Kuala_Lumpur, locale `ms_MY.UTF-8`.
   - Install `openssh-server` (password auth **enabled** for the backend account),
     `telnetd` + `xinetd` if you want telnet (see docs' recipe).
   - Create the account Cowrie will log into: `backend_user`/`backend_pass`
     (e.g. a boring `svc-deploy`), password auth.
   - **Reuse your staged files**: motd/issue (BM banners), `/etc/passwd`-consistent
     users (`deploy`, `backup-ops`, `audit`), `/home/deploy` with `.env`,
     `.bash_history`, `.ssh/config`, the dud `id_rsa_sandaran`, `/opt/skrip/
     sandaran_harian.sh`, nginx/php/mysql configs, `ps aux`-plausible services.
   - No real credentials, no sensitive data — a honeypot VM is sacrificial.
3. Shut down, copy the qcow2 to the sensor:
   `/var/lib/cowrie/images/kl-prod-app-02.qcow2`, `chown cowrie:cowrie`.

## 5.4 Pool configuration (sensor)
```ini
[honeypot]
backend = proxy

[proxy]
backend = pool
pool = local
pool_max_vms = 3            # 3 × 1 GB guests on a 4 GB sensor
pool_vm_unused_timeout = 600
pool_share_guests = true
backend_user = svc-deploy   # account inside the guest image
backend_pass = <strong-password>

[backend_pool]
pool_only = false
listen_endpoints = tcp:6415:interface=127.0.0.1
recycle_period = 1500
save_snapshots = true       # keep per-VM diffs for analysis
snapshot_path = ${honeypot:state_path}/snapshots
guest_image_path = /var/lib/cowrie/images/kl-prod-app-02.qcow2
guest_hypervisor = KVM      # or QEMU without /dev/kvm
guest_memory = 1024
guest_ssh_port = 22
guest_telnet_port = 23
guest_tag = kl-prod-app-02
# guest_qemu_machine: pick a q35 machine from `qemu-system-x86_64 -machine help`
```
Watch for `PoolServerFactory starting on 6415` and `Guest 0 ready for connections`
in `cowrie.log`; before guests are ready, connections are dropped.

**Snapshot analysis:** `save_snapshots` + the SNAPSHOTS tooling gives you
filesystem diffs of what the attacker changed — feed findings into your
pipeline/ATT&CK mapping later.

**Security invariants:** never loosen `default_filter.xml` casually (guest egress is
restricted on purpose); the proxy↔pool protocol is unencrypted — keep
`listen_endpoints` on loopback/WireGuard if the pool ever moves to its own box
(`pool = remote` + `use_nat`/`nat_public_ip`).

---

# PHASE 6 — Backend VPS: OpenCTI stack (Docker Compose)

Replace the hand-built local stack (opencti-platform/opensearch/worker/minio units)
with the official compose deployment — Filigran recommends containers for production.

```bash
sudo apt install -y docker.io docker-compose-v2 git
sudo sysctl -w vm.max_map_count=1048576
echo vm.max_map_count=1048576 | sudo tee /etc/sysctl.d/99-opencti.conf

git clone https://github.com/OpenCTI-Platform/docker /opt/opencti-docker
cd /opt/opencti-docker && git checkout <latest release tag>   # pin! never :latest
```

`.env` / compose edits for a 16 GB box:
- `ELASTIC_MEMORY_SIZE=4g` (6g if you have headroom)
- `NODE_OPTIONS=--max-old-space-size=4096`
- one worker replica (not three)
- drop services you don't need (XTM One / extra connectors) to save RAM
- publish OpenCTI on loopback only: `127.0.0.1:4000:8080` (4000 keeps your
  connector/worker configs unchanged)
- strong unique passwords for RabbitMQ/Redis/ES/MinIO/OpenCTI admin

```bash
sudo docker compose up -d
sudo docker compose ps
```

First login: `ssh -L 4000:127.0.0.1:4000 deploy@backend` →
`http://127.0.0.1:4000` → create admin → Settings → API keys → create a token for
the connector+worker. (All other ports — 5672/15672/6379/9200/9000/9001 — stay
loopback/Docker-internal; ufw already blocks everything but 2202/51820.)

> Alternative if you'd rather replicate your laptop exactly: keep your
> source-build units (`opencti-platform`, `opencti-opensearch`, `opencti-worker`,
> `minio`) with `User=deploy` and VPS paths. It works (it's what you proved locally)
> — but compose gives you version pinning, one-command upgrades, and Filigran's
> recommended layout. Either way the *rest* of this plan is identical.

---

# PHASE 7 — TAXII + pipeline + connector (your code, adapted)

## 7.1 Medallion TAXII (backend)
```bash
sudo python3 -m venv /opt/taxii/venv
sudo /opt/taxii/venv/bin/pip install medallion
# copy your working config from the laptop:
#   /home/cowrie/cowrie/taxii_server/medallion_config.json -> /opt/taxii/
# (template in Appendix B if you need to rebuild it; collection id must stay
#  91a7b528-80eb-42ed-a74d-c6fbd5a26116 to match all your configs)
```
Listen on the WireGuard IP so the sensor can push (Appendix A.2 unit:
`--host 10.7.0.1 --port 5000`), and firewall: `sudo ufw allow from 10.7.0.0/24 to
any port 5000 proto tcp`.

## 7.2 Pipeline (sensor)
```bash
sudo python3 -m venv /opt/threat-intel/venv
sudo /opt/threat-intel/venv/bin/pip install python-dotenv stix2
sudo mkdir -p /opt/threat-intel
sudo cp /home/deploy/setup-cowrie/threat-intel/pipeline.py /opt/threat-intel/
```
`/opt/threat-intel/.env` (fresh secrets!):
```
ILMU_API_KEY=<rotate or reuse>
ILMU_MODEL=ilmu-glm-5.3
TAXII_USER=cowrie_sensor
TAXII_PASS=<NEW random password, also in medallion config>
TAXII_COLLECTION_URL=http://10.7.0.1:5000/cowrie_api/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/
COWRIE_JSON=/home/cowrie/cowrie/var/log/cowrie/cowrie.json
```
The unit (A.3) runs as `cowrie` (it must read `cowrie.json`); make `.env` readable:
`sudo chown root:cowrie /opt/threat-intel/.env && sudo chmod 640 …`.

> Key-placement tradeoff: the pipeline needs the ILMU key to run on the sensor (it
> tails the local log). If you'd rather keep the key off the exposed box, instead
> ship `cowrie.json` to the backend (rsync cron / output_socketlog / output_rmq) and
> run the pipeline there. Costs one more moving part; your call.

## 7.3 Connector (backend)
```bash
sudo python3 -m venv /opt/threat-intel/venv
sudo /opt/threat-intel/venv/bin/pip install python-dotenv pyyaml pycti taxii2-client
sudo cp /home/deploy/setup-cowrie/threat-intel/taxii_ingest_connector.py /opt/threat-intel/
# deploy as config.yml (the connector reads <script dir>/config.yml):
sudo cp /home/deploy/setup-cowrie/threat-intel/taxii-ingest-config.yml /opt/threat-intel/config.yml
```
Edit `/opt/threat-intel/config.yml`: `taxii_collection_url:
http://127.0.0.1:5000/cowrie_api/...` (loopback on the backend), the new
`taxii_pass`, `opencti.url: http://127.0.0.1:4000`, and the new OpenCTI token.
Unit in A.4. Your connector auto-runs as EXTERNAL_IMPORT (or trigger it manually in
the UI — you set `auto: false`).

## 7.4 Enable and watch
```bash
sudo systemctl enable --now taxii-server cowrie-threat-pipeline opencti-taxii-ingest
journalctl -u cowrie-threat-pipeline -f    # '[pipeline] tailing …'
journalctl -u opencti-taxii-ingest -f      # 'ingested bundle with N objects'
```

---

# PHASE 8 — End-to-end verification checklist

Do all of this **from an external IP** (your phone hotspot, a friend's box — the
pipeline ignores 127.* sources, and loopback doesn't traverse iptables rules):

1. `nc -w2 <sensor> 22` → exact banner, no more, no less.
2. `ssh root@<sensor>` → 2–5 failures then success (AuthRandom), or your chosen
   weak creds; then `cat /etc/motd` (BM banner), `ls /home` (aminah + deploy +
   backup-ops), `cat /home/deploy/.env` (decoy creds), `wget http://example.com/`
   (download captured), `uname -a` (noble kernel).
3. `ssh deploy@<sensor>` with a wrong password → clean failure (like real sshd).
4. honeydet scan → no Cowrie signatures fire (Phase 4).
5. On sensor: `tail /home/cowrie/cowrie/var/log/cowrie/cowrie.json` → your events
   (`cowrie.login.successful`, `cowrie.command.input`,
   `cowrie.session.file_download` with `shasum`).
6. Wait > 60 s after the session ends (your FLUSH_IDLE_SECONDS) → pipeline logs
   `[pipeline] reporting <your-ip>: severity=…, techniques=[…]`.
7. TAXII check on backend:
   `curl -u cowrie_sensor:<pass> http://127.0.0.1:5000/cowrie_api/collections/91a7…/objects/`
8. OpenCTI UI: Indicators (your test IP, `severity-*` + `mitre-*` labels), Report
   with the ILMU LLM's 3-paragraph analyst write-up, Sighting on the sensor
   identity.
9. Optional: point a second sensor/VPS at it later — your architecture is
   per-sensor state dirs + one shared TAXII/OpenCTI.

---

# PHASE 9 — Luring attackers (what actually happens)

- **You don't need to do anything active.** Internet-wide scanners (masscan can
  sweep all of IPv4 in ~5–10 h; ZMap in <45 min on 1 Gbps; Shodan/Censys crawl
  continuously) find every open port 22 automatically. Commonly reported
  experience: first SYN within **minutes**, first SSH brute-force within
  **minutes-to-hours**, steady botnet traffic from day one. Measure your own
  first-hit timestamp in `cowrie.json` — it's the best stat you'll own.
- **Shodan/Censys indexing happens passively** — your banner becomes searchable
  (that's also why a *non-default* banner matters: attackers query for known
  honeypot-default banners).
- **Botnet economics do the luring:** weak-looking auth (AuthRandom or 1–2 weak
  passwords) + plausible Ubuntu banner + port 22 = exactly what credential-stuffing
  botnets seek. Your STIX pipeline then turns their sessions into intelligence.
- **AI attackers like ARTEX** (BaaRai/ARTEX — an operator-driven, LLM-powered pentest
  platform with real tools: nmap, nuclei, bash): it is *not* an autonomous worm; it
  only reaches you if someone scopes your IP/domain into a task. If it ever does,
  it will nmap you, see a realistic Ubuntu sshd, attempt credential guessing, and
  run post-exploitation commands — all of which your honeypot captures (and with the
  pool, actually executes in a disposable VM). You cannot "bait" ARTEX specifically;
  you can only be a convincing target.
- **Optional, community-spirited:** enable `[output_dshield]` (SANS) to contribute
  your findings — also increases the "real security-conscious server" look.
- **Never:** advertise the IP on hacking forums, attack back, port-scan your
  attackers, or relay traffic — that converts you from researcher to attacker
  (Akta 563 + provider AUP + it de-anonymizes your project).

---

# PHASE 10 — Operations

- **Logs:** `logtype = rotating` (default) rotates `cowrie.log`/`cowrie.json` at
  midnight; archive old `cowrie.json-*` to the backend over WireGuard (rsync cron)
  — cheap off-box redundancy.
- **Disk:** watch `var/lib/cowrie/downloads/` (malware! keep 750, cowrie-only),
  `tty/`, and pool `snapshots/` (~20 MB+/VM with save_snapshots). A weekly cron
  with `du -s` alerts suffices at this scale.
- **IP reputation:** if the sensor IP lands on AbuseIPDB/blocklists or gets
  null-routed (Shinjiru's DDoS 3-strikes), rebuild the sensor from this plan on a
  new IP in an hour — that's why sensor and backend are separate.
- **ILMU API cost:** LLM backend = one API call per attacker command; rate limits
  (2.4) cap it at 20/min/IP. Monitor your ILMU usage dashboard weekly; the
  pipeline's per-IP analysis is 1 call per flush, negligible.
- **ML model:** `SeverityModel` trains on synthetic rules at startup. Once you have
  weeks of real labeled sessions, persist a model trained on real data (your code
  already anticipates `--train`), and re-run monthly.
- **Upgrades:** `pip install --upgrade cowrie` (stop/start from the state dir);
  re-run honeydet after every upgrade (new tells appear and get fixed upstream —
  e.g. `echo $$`/`df -h` tells were fixed in 3.1.6/3.1.8).
- **Backups (backend):** `docker compose down` + tar the esdata/s3/redis/amqp
  volumes nightly; OpenCTI data is the valuable part.
- **Patch cadence:** unattended-upgrades on both boxes; the sensor *pretends* to be
  stale, it must not *be* stale.

---

# Appendix A — VPS-adapted systemd units

### A.1 `cowrie.service` (sensor)
```ini
[Unit]
Description=Cowrie SSH/Telnet honeypot (Malaysian persona)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=cowrie
Group=cowrie
WorkingDirectory=/home/cowrie/cowrie
Environment=AUTHBIND_ENABLED=yes
ExecStart=/home/cowrie/cowrie/cowrie-env/bin/cowrie start -n
ExecStop=/home/cowrie/cowrie/cowrie-env/bin/cowrie stop
Restart=on-failure
RestartSec=10
# hardening
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/home/cowrie/cowrie/var /home/cowrie/cowrie/honeyfs
ProtectHome=read-only
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```
(`cowrie start -n` = foreground/nodaemon so systemd tracks it. Stop/start must run
from the same WorkingDirectory — documented Cowrie behavior.)

### A.2 `taxii-server.service` (backend)
```ini
[Unit]
Description=Medallion TAXII 2.1 server (Cowrie sensor collection)
After=network.target wg-quick@wg0.service

[Service]
Type=simple
User=deploy
Group=deploy
WorkingDirectory=/opt/taxii
ExecStart=/opt/taxii/venv/bin/medallion /opt/taxii/medallion_config.json --host 10.7.0.1 --port 5000
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

### A.3 `cowrie-threat-pipeline.service` (sensor)
```ini
[Unit]
Description=Cowrie threat-intel pipeline (ML + ATT&CK + LLM -> STIX/TAXII)
After=cowrie.service
Wants=cowrie.service

[Service]
Type=simple
User=cowrie
Group=cowrie
ExecStart=/opt/threat-intel/venv/bin/python /opt/threat-intel/pipeline.py
Restart=on-failure
RestartSec=10
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```
(The pipeline retries the TAXII connection itself — it doesn't need the remote unit
ordered.)

### A.4 `opencti-taxii-ingest.service` (backend)
```ini
[Unit]
Description=OpenCTI TAXII ingestion connector (Cowrie collection)
After=docker.service taxii-server.service
Requires=docker.service

[Service]
Type=simple
User=deploy
Group=deploy
WorkingDirectory=/opt/threat-intel
ExecStart=/opt/threat-intel/venv/bin/python /opt/threat-intel/taxii_ingest_connector.py
Restart=on-failure
RestartSec=15

[Install]
WantedBy=multi-user.target
```
*(Your repo units for opencti-platform / opencti-opensearch / opencti-worker / minio
are superseded by Docker Compose in Phase 6 — keep them only if you choose the
manual variant.)*

---

# Appendix B — reference snippets

### B.1 `medallion_config.json` (rebuild if needed — match your local one)
```json
{
  "users": { "cowrie_sensor": { "password": "TAXII_PASS_GOES_HERE" } },
  "backend": {
    "module": "medallion.backends.memory",
    "memory": {
      "collections": [{
        "id": "91a7b528-80eb-42ed-a74d-c6fbd5a26116",
        "title": "Cowrie sensor collection",
        "description": "STIX 2.1 bundles from the kl-prod-app-02 sensor",
        "can_read":  ["cowrie_sensor"],
        "can_write": ["cowrie_sensor"],
        "media_types": ["application/stix+json;version=2.1"]
      }]
    }
  }
}
```
(Replaces your local `/home/cowrie/cowrie/taxii_server/medallion_config.json` —
copy the real one if it differs; the memory backend doesn't persist, which is fine
since OpenCTI is the system of record.)

### B.2 Corrected `userdb.txt` (option b — no wildcard-accept lines)
```
# format: user:x:password — first match wins; '*'=any, '!password'=deny, /regex/
root:x:!root
root:x:!123456
root:x:!/honeypot/i
deploy:x:deploy123
deploy:x:Deploy@2024
backup-ops:x:sandaran01
test:x:test
ubuntu:x:ubuntu
```
(Or keep your file and switch to `auth_class = AuthRandom` — then userdb is
bypassed for the success decision; both kill the "random password works" tell.)

### B.3 Persona config diffs to commit
- `files/cowrie.cfg.persona`: add `backend = llm`, `contents_path`,
  `auth_class(+parameters)`, `sensor_name`, `[ssh] listen_endpoints/ciphers/macs`,
  `[telnet]` block, corrected `kernel_build_string`, `rate_limit_*` under `[llm]`,
  `debug = false`.
- `files/userdb.txt`: fix the inverted comment; remove `user:x:*` accept-anything
  lines (or switch to AuthRandom).
- `apply_malaysian_persona.sh`: no path changes needed (already `/home/cowrie/cowrie`);
  consider adding the pickle `embed` step from 2.6 so decoys are real.

---

# Appendix C — Firewall matrix (sensor)

| Port | Proto | Source | Purpose |
|---|---|---|---|
| 22 | tcp | any | **Cowrie SSH** (authbind) |
| 23 | tcp | any | **Cowrie Telnet** |
| 2202 | tcp | your IP / WG only | real sshd (keys only) |
| 51820 | udp | backend IP | WireGuard |
| everything else | — | deny | — |

Backend: 2202 (you), 51820 (sensor), 5000/tcp **from 10.7.0.0/24 only** (TAXII),
everything else deny; OpenCTI on 127.0.0.1:4000 via SSH tunnel.

---

# References

- Cowrie docs: https://docs.cowrie.org/en/stable/ — INSTALL (port 22, authbind,
  fsctl, createfs), HONEYFS, FAQ (`phil` tell, userdb), PROXY, BACKEND_POOL, LLM,
  systemd, OUTPUT.
- Config truth: https://github.com/cowrie/cowrie/blob/main/src/cowrie/data/etc/cowrie.cfg.dist
- userdb semantics: https://raw.githubusercontent.com/cowrie/cowrie/main/src/cowrie/core/auth.py
- honeydet (honeypot fingerprints): https://github.com/referefref/honeydet
- HASSH: https://github.com/salesforce/hassh
- ARTEX: https://github.com/BaaRai/ARTEX
- OpenCTI deployment: https://docs.opencti.io/latest/deployment/overview/ and
  /installation/; compose: https://github.com/OpenCTI-Platform/docker
- Shinjiru MY VPS + AUP: https://www.shinjiru.com/vps-linux/ ,
  https://www.shinjiru.com/acceptable-use-policy-aup/
- IP ServerOne: https://www.ipserverone.com/ ; Vultr regions (no MY):
  https://api.vultr.com/v2/regions
- masscan/ZMap scan rates: https://github.com/robertdavidgraham/masscan , https://zmap.io/
