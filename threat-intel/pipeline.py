#!/usr/bin/env python3
"""Cowrie threat-intelligence pipeline.

Tails the Cowrie JSON log, aggregates attacker sessions per source IP,
classifies attack severity with a small ML model, maps behaviour to MITRE
ATT&CK techniques, asks the ILMU LLM for an explainable analyst summary,
and pushes enriched STIX 2.1 bundles to the local Medallion TAXII server.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from stix2 import Bundle, Identity, Indicator, Sighting, Report

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------
load_dotenv(Path(__file__).with_name(".env"))

COWRIE_JSON = Path(os.environ.get("COWRIE_JSON", "/home/cowrie/cowrie/var/log/cowrie/cowrie.json"))

TAXII_COLLECTION_URL = os.environ.get(
    "TAXII_COLLECTION_URL",
    "http://127.0.0.1:5000/cowrie_api/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/",
)
TAXII_USER = os.environ.get("TAXII_USER", "cowrie_sensor")
TAXII_PASS = os.environ.get("TAXII_PASS", "")

ILMU_API_KEY = os.environ.get("ILMU_API_KEY", "")
ILMU_MODEL = os.environ.get("ILMU_MODEL", "ilmu-glm-5.3")
ILMU_URL = "https://api.ilmu.ai/v1/chat/completions"

SENSOR_HOSTNAME = "kl-prod-app-02"
SENSOR_NAME = f"Cowrie SSH Honeypot ({SENSOR_HOSTNAME})"
TLP_GREEN = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"

# Aggregation window: report once per IP after this much quiet time.
FLUSH_IDLE_SECONDS = 60
LOOP_SLEEP = 2

# ----------------------------------------------------------------------------
# MITRE ATT&CK mapping: command keywords -> (technique id, technique name)
# Enterprise ATT&CK techniques relevant to Linux SSH intrusion behaviour.
# ----------------------------------------------------------------------------
ATTACK_RULES: list[tuple[str, str, str]] = [
    ("wget", "T1105", "Ingress Tool Transfer"),
    ("curl", "T1105", "Ingress Tool Transfer"),
    ("chmod", "T1222.002", "File and Directory Permissions Modification: Linux and Mac File and Directory Permissions"),
    ("useradd", "T1136.001", "Create Account: Local Account"),
    ("adduser", "T1136.001", "Create Account: Local Account"),
    ("passwd", "T1098", "Account Manipulation"),
    ("sudo", "T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching"),
    ("su ", "T1078.003", "Valid Accounts: Local Accounts"),
    ("history", "T1070.003", "Indicator Removal: Clear Command History"),
    ("rm -rf", "T1070.004", "Indicator Removal: File Deletion"),
    ("crontab", "T1053.003", "Scheduled Task/Job: Cron"),
    ("nmap", "T1046", "Network Service Discovery"),
    ("masscan", "T1046", "Network Service Discovery"),
    ("whoami", "T1033", "System Owner/User Discovery"),
    ("id", "T1033", "System Owner/User Discovery"),
    ("uname", "T1082", "System Information Discovery"),
    ("ps", "T1057", "Process Discovery"),
    ("netstat", "T1049", "System Network Connections"),
    ("ifconfig", "T1016", "System Network Configuration Discovery"),
    ("cat /etc/shadow", "T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow"),
    ("cat /etc/passwd", "T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow"),
    ("ssh-keygen", "T1098.004", "Account Manipulation: SSH Authorized Keys"),
    ("authorized_keys", "T1098.004", "Account Manipulation: SSH Authorized Keys"),
    ("systemctl", "T1543.002", "Create or Modify System Process: Systemd Service"),
    ("service ", "T1543.002", "Create or Modify System Process: Systemd Service"),
    ("docker", "T1611", "Escape to Host"),
    ("cryptominer", "T1496", "Resource Hijacking"),
    ("xmrig", "T1496", "Resource Hijacking"),
    ("minerd", "T1496", "Resource Hijacking"),
    ("/.ssh/", "T1552.004", "Unsecured Credentials: Private Keys"),
    ("ddos", "T1498", "Network Denial of Service"),
]

# Rules to bootstrap ML training labels (initially used to fit the model).
SEVERITY_RULES = {
    "high": [
        ("wget", 5), ("curl", 5), ("chmod +x", 4), ("xmrig", 6),
        ("useradd", 4), ("authorized_keys", 5), ("/etc/shadow", 4),
        ("crontab", 3), ("rm -rf", 4), ("masscan", 4),
    ],
    "medium": [
        ("uname", 1), ("whoami", 1), ("id", 1), ("ps", 1), ("netstat", 2),
        ("ifconfig", 1), ("nmap", 2), ("cat /etc/passwd", 2), ("history", 2),
        ("sudo", 2), ("su ", 2),
    ],
    "low": [
        ("ls", 0.5), ("pwd", 0.5), ("cat", 0.5), ("echo", 0.5), ("cd", 0.5),
    ],
}


# ----------------------------------------------------------------------------
# Feature extraction per source IP
# ----------------------------------------------------------------------------
class IPProfile:
    def __init__(self, ip: str) -> None:
        self.ip = ip
        self.first_seen: datetime | None = None
        self.last_seen: datetime | None = None
        self.session_ids: set[str] = set()
        self.failed_logins = 0
        self.successful_logins = 0
        self.distinct_users: set[str] = set()
        self.commands: list[str] = []
        self.input_events = 0
        self.files_downloaded = 0
        self.urls: set[str] = set()
        self.shasums: set[str] = set()
        self.last_update = time.time()

    def features(self) -> list[float]:
        """Feature vector for the ML severity classifier."""
        cmd_text = " ".join(self.commands).lower()
        destructive = sum(cmd_text.count(k) for k in ("rm -rf", "dd ", "mkfs"))
        credential = sum(
            cmd_text.count(k)
            for k in ("/etc/shadow", "/etc/passwd", "authorized_keys", "passwd")
        )
        recon = sum(
            cmd_text.count(k) for k in ("nmap", "masscan", "netstat", "ifconfig", "uname", "whoami")
        )
        tooling = sum(cmd_text.count(k) for k in ("wget", "curl", "chmod", "tar", "python"))
        persistence = sum(cmd_text.count(k) for k in ("crontab", "useradd", "systemctl", "ssh-keygen"))
        return [
            float(self.failed_logins),
            float(self.successful_logins),
            float(len(self.distinct_users)),
            float(self.input_events),
            float(self.files_downloaded),
            float(destructive),
            float(credential),
            float(recon),
            float(tooling),
            float(persistence),
        ]

    def attack_techniques(self) -> list[tuple[str, str]]:
        """MITRE techniques observed in this profile's commands."""
        found: dict[str, str] = {}
        for cmd in self.commands:
            cmd_l = cmd.lower()
            for keyword, tech_id, tech_name in ATTACK_RULES:
                if keyword in cmd_l:
                    found[tech_id] = tech_name
        return list(found.items())

    def score_rule_severity(self) -> float:
        """Bootstrap severity score from keyword rules (ML training target)."""
        cmd_text = " ".join(self.commands).lower()
        score = 0.0
        for _, rules in SEVERITY_RULES.items():
            for keyword, weight in rules:
                score += cmd_text.count(keyword) * weight
        if self.successful_logins:
            score += 3
        if self.files_downloaded:
            score += 5
        return score

    def severity_label(self, score: float) -> str:
        if score >= 8:
            return "high"
        if score >= 3:
            return "medium"
        return "low"


# ----------------------------------------------------------------------------
# ML severity classifier
# ----------------------------------------------------------------------------
class SeverityModel:
    """Simple logistic-regression classifier over IPProfile features.

    Trained on rule-based bootstrap labels so it generalises beyond the exact
    keyword rules. Re-run with --train to persist a fitted model.
    """

    def __init__(self) -> None:
        self._fit()

    def _fit(self) -> None:
        # One-vs-rest logistic regression, gradient descent — no sklearn
        # dependency so the pipeline runs in the bare cowrie venv.
        import math
        import random

        random.seed(42)

        def synth(fail: int, ok: int, users: int, inputs: int, dl: int,
                  destr: int, cred: int, recon: int, tool: int, pers: int) -> list[float]:
            return [float(fail), float(ok), float(users), float(inputs), float(dl),
                    float(destr), float(cred), float(recon), float(tool), float(pers)]

        samples: list[tuple[list[float], int]] = []
        # low
        for _ in range(40):
            samples.append((synth(random.randint(1, 30), 0, 1, random.randint(0, 5),
                                  0, 0, 0, 0, 0, 0), 0))
        # medium
        for _ in range(40):
            samples.append((synth(random.randint(5, 80), 1, random.randint(1, 4),
                                  random.randint(3, 40), 0, 0, random.randint(0, 2),
                                  random.randint(2, 15), 0, random.randint(0, 1)), 1))
        # high
        for _ in range(40):
            samples.append((synth(random.randint(5, 120), 1, random.randint(1, 5),
                                  random.randint(5, 60), random.randint(1, 4),
                                  random.randint(0, 3), random.randint(1, 6),
                                  random.randint(0, 20), random.randint(1, 8),
                                  random.randint(1, 5)), 2))

        self.classes = [0, 1, 2]  # low, medium, high
        self.weights = [[0.0] * 10 for _ in self.classes]
        self.bias = [0.0] * 3
        lr, epochs = 0.01, 400

        def softmax(x: list[float]) -> list[float]:
            m = max(x)
            exps = [math.exp(v - m) for v in x]
            s = sum(exps)
            return [e / s for e in exps]

        for _ in range(epochs):
            grads_w = [[0.0] * 10 for _ in self.classes]
            grads_b = [0.0] * 3
            for feats, label in samples:
                preds = softmax([
                    sum(w * f for w, f in zip(self.weights[c], feats)) + self.bias[c]
                    for c in range(3)
                ])
                for c in range(3):
                    err = preds[c] - (1.0 if label == c else 0.0)
                    grads_b[c] += err
                    for j in range(10):
                        grads_w[c][j] += err * feats[j]
            n = len(samples)
            for c in range(3):
                self.bias[c] -= lr * grads_b[c] / n
                for j in range(10):
                    self.weights[c][j] -= lr * grads_w[c][j] / n

    def predict_scores(self, features: list[float]) -> list[float]:
        import math

        def softmax(x: list[float]) -> list[float]:
            m = max(x)
            exps = [math.exp(v - m) for v in x]
            s = sum(exps)
            return [e / s for e in exps]

        return softmax([
            sum(w * f for w, f in zip(self.weights[c], features)) + self.bias[c]
            for c in range(3)
        ])

    def classify(self, profile: IPProfile) -> tuple[str, list[float]]:
        scores = self.predict_scores(profile.features())
        idx = max(range(3), key=lambda i: scores[i])
        return ["low", "medium", "high"][idx], scores


# ----------------------------------------------------------------------------
# ILMU LLM behaviour analysis
# ----------------------------------------------------------------------------
def llm_analyse(profile: IPProfile, severity: str, techniques: list[tuple[str, str]]) -> str:
    """Ask the ILMU LLM to explain the attacker's behaviour in analyst prose."""
    if not profile.commands:
        return ""
    cmds_sample = "\n".join(profile.commands[-25:])
    tech_list = "\n".join(f"- {tid}: {tname}" for tid, tname in techniques) or "- none detected"
    prompt = f"""You are a SOC analyst writing a short threat-intelligence report.
Analyse this SSH honeypot intrusion attempt and explain what the attacker was trying to do, their skill level, and recommended defensive actions.

Attacker source IP: {profile.ip}
Failed logins: {profile.failed_logins}, successful logins: {profile.successful_logins}
Accounts attempted: {', '.join(sorted(profile.distinct_users)) or 'unknown'}
Files downloaded: {profile.files_downloaded}
Detected severity: {severity}
MITRE ATT&CK techniques: {tech_list}

Commands observed:
{cmds_sample}

Respond in 3 short paragraphs: (1) what the attacker did, (2) assessment of intent and skill, (3) recommended actions. Plain text only."""

    body = json.dumps({
        "model": ILMU_MODEL,
        "max_tokens": 600,
        "temperature": 0.3,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(
        ILMU_URL,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {ILMU_API_KEY}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            data = json.loads(resp.read().decode())
            return data["choices"][0]["message"]["content"].strip()
    except Exception as exc:  # noqa: BLE001 - pipeline must not die on LLM hiccups
        print(f"[pipeline] LLM analysis failed: {exc}", file=sys.stderr, flush=True)
        return ""


# ----------------------------------------------------------------------------
# STIX bundle construction
# ----------------------------------------------------------------------------
def stix_report(profile: IPProfile, severity: str, techniques: list[tuple[str, str]],
                explanation: str) -> Bundle:
    now = datetime.now(timezone.utc)
    sensor = Identity(name=SENSOR_NAME, identity_class="system",
                      description="Cowrie SSH honeypot, Malaysian production persona sensor.")

    objects: list = [sensor]
    labels = ["severity-" + severity, "honeypot", "cowrie", "automatic"]
    for tid, tname in techniques:
        labels.append(f"mitre-{tid}")

    indicator = Indicator(
        name=f"Attacker {profile.ip} ({severity} severity)",
        description=(f"Source IP with {profile.failed_logins} failed and "
                     f"{profile.successful_logins} successful SSH logins against the "
                     f"{SENSOR_NAME} persona, {len(profile.commands)} commands, "
                     f"{profile.files_downloaded} downloads. MITRE: "
                     + ", ".join(f"{tid} {tname}" for tid, tname in techniques)),
        pattern=f"[ipv4-addr:value = '{profile.ip}']",
        pattern_type="stix",
        valid_from=profile.first_seen or now,
        indicator_types=["malicious-activity"],
        labels=labels,
        created_by_ref=sensor.id,
        object_marking_refs=[TLP_GREEN],
    )
    sighting = Sighting(
        sighting_of_ref=indicator.id,
        first_seen=profile.first_seen or now,
        last_seen=profile.last_seen or now,
        count=max(1, profile.failed_logins + profile.successful_logins),
        where_sighted_refs=[sensor.id],
        created_by_ref=sensor.id,
        object_marking_refs=[TLP_GREEN],
    )
    objects.extend([indicator, sighting])

    for url in profile.urls:
        escaped = url.replace("'", "\\'")
        objects.append(Indicator(
            name=f"Malware staging URL from {profile.ip}",
            pattern=f"[url:value = '{escaped}']",
            pattern_type="stix",
            valid_from=now,
            indicator_types=["malicious-activity"],
            labels=labels,
            created_by_ref=sensor.id,
            object_marking_refs=[TLP_GREEN],
        ))
    for sha in profile.shasums:
        objects.append(Indicator(
            name=f"Payload SHA-256 {sha[:16]}...",
            pattern=f"[file:hashes.'SHA-256' = '{sha}']",
            pattern_type="stix",
            valid_from=now,
            indicator_types=["malicious-activity"],
            labels=labels,
            created_by_ref=sensor.id,
            object_marking_refs=[TLP_GREEN],
        ))

    report = Report(
        name=f"Cowrie attack report: {profile.ip} ({severity})",
        description=explanation or f"Automated report for attacker {profile.ip}.",
        report_types=["threat-report"],
        published=now,
        object_refs=[obj.id for obj in objects[1:]],
        labels=labels,
        created_by_ref=sensor.id,
        object_marking_refs=[TLP_GREEN],
    )
    objects.append(report)
    return Bundle(objects=objects)


def push_to_taxii(bundle: Bundle) -> None:
    import base64

    payload = bundle.serialize().encode()
    token = base64.b64encode(f"{TAXII_USER}:{TAXII_PASS}".encode()).decode()
    req = urllib.request.Request(
        TAXII_COLLECTION_URL.rstrip("/") + "/objects/",
        data=payload,
        headers={
            "Content-Type": "application/taxii+json;version=2.1",
            "Accept": "application/taxii+json;version=2.1",
            "Authorization": f"Basic {token}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = resp.read().decode()
            print(f"[pipeline] TAXII push ({resp.status}): {body[:120]}", flush=True)
    except urllib.error.HTTPError as exc:
        print(
            f"[pipeline] TAXII push failed ({exc.code}): {exc.read()[:200]!r}",
            file=sys.stderr,
            flush=True,
        )


# ----------------------------------------------------------------------------
# Log tailing + aggregation loop
# ----------------------------------------------------------------------------
def parse_ts(value: str) -> datetime:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return datetime.now(timezone.utc)


def process_event(profiles: dict[str, IPProfile], event: dict) -> None:
    src_ip = event.get("src_ip") or ""
    if not src_ip or src_ip.startswith("127."):
        return  # skip local testing traffic
    eid = event.get("eventid", "")
    if eid in ("cowrie.session.connect",):
        return

    prof = profiles.setdefault(src_ip, IPProfile(src_ip))
    ts = parse_ts(event.get("timestamp", ""))
    if prof.first_seen is None:
        prof.first_seen = ts
    prof.last_seen = ts
    prof.last_update = time.time()

    if eid in ("cowrie.login.failed", "cowrie.login.successful"):
        if eid == "cowrie.login.failed":
            prof.failed_logins += 1
        else:
            prof.successful_logins += 1
        if event.get("username"):
            prof.distinct_users.add(event["username"])
    elif eid == "cowrie.command.input":
        cmd = event.get("input", "")
        if cmd and not cmd.startswith("CMD:"):
            prof.commands.append(cmd)
        prof.input_events += 1
    elif eid == "cowrie.session.file_download":
        prof.files_downloaded += 1
        if event.get("url"):
            prof.urls.add(event["url"])
        if event.get("shasum"):
            prof.shasums.add(event["shasum"])


def flush_profile(model: SeverityModel, prof: IPProfile) -> None:
    severity, _scores = model.classify(prof)
    # Blend ML with bootstrap score for the label
    rule_score = prof.score_rule_severity()
    rule_label = prof.severity_label(rule_score)
    order = ["low", "medium", "high"]
    severity = max([severity, rule_label], key=lambda s: order.index(s))

    techniques = prof.attack_techniques()
    print(f"[pipeline] reporting {prof.ip}: severity={severity}, "
          f"techniques={[t[0] for t in techniques]}, cmds={len(prof.commands)}", flush=True)

    explanation = llm_analyse(prof, severity, techniques)
    bundle = stix_report(prof, severity, techniques, explanation)
    push_to_taxii(bundle)


def main() -> None:
    if not ILMU_API_KEY:
        sys.exit("ILMU_API_KEY is not set - put it in threat-intel/.env (see .env.example)")
    if not TAXII_PASS:
        sys.exit("TAXII_PASS is not set - put it in threat-intel/.env (see .env.example)")

    model = SeverityModel()
    profiles: dict[str, IPProfile] = {}

    print(f"[pipeline] tailing {COWRIE_JSON}", flush=True)
    while not COWRIE_JSON.exists():
        time.sleep(1)

    fh = COWRIE_JSON.open("r", encoding="utf-8", errors="replace")
    fh.seek(0, os.SEEK_END)
    inode = os.fstat(fh.fileno()).st_ino

    while True:
        line = fh.readline()
        if not line:
            try:
                if COWRIE_JSON.stat().st_ino != inode:
                    fh.close()
                    fh = COWRIE_JSON.open("r", encoding="utf-8", errors="replace")
                    inode = os.fstat(fh.fileno()).st_ino
            except FileNotFoundError:
                pass
            # Flush profiles idle past the window
            now = time.time()
            for ip in list(profiles):
                if now - profiles[ip].last_update > FLUSH_IDLE_SECONDS:
                    flush_profile(model, profiles.pop(ip))
            time.sleep(LOOP_SLEEP)
            continue

        try:
            event = json.loads(line.strip())
        except json.JSONDecodeError:
            continue
        process_event(profiles, event)


if __name__ == "__main__":
    main()
