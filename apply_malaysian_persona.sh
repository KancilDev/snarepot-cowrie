#!/usr/bin/env bash
# Apply the Malaysian-persona honeypot customizations to /home/cowrie/cowrie.
# Run as:  sudo -A bash apply_malaysian_persona.sh
set -euo pipefail

COWRIE_HOME="/home/cowrie/cowrie"
STAGE="$(cd "$(dirname "$0")" && pwd)/files"
ENV_FILE="$(cd "$(dirname "$0")" && pwd)/threat-intel/.env"
STAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP_DIR="${COWRIE_HOME}/etc/backups_${STAMP}"

[ -d "${COWRIE_HOME}" ] || { echo "ERROR: ${COWRIE_HOME} not found"; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "ERROR: run with sudo"; exit 1; }

# Load secrets (ILMU_API_KEY etc.) without committing them
if [ -f "${ENV_FILE}" ]; then
    while IFS='=' read -r key value; do
        case "${key}" in ''|\#*) continue ;; esac
        export "${key}=${value}"
    done < "${ENV_FILE}"
fi

echo "==> Backing up to ${BACKUP_DIR}"
mkdir -p "${BACKUP_DIR}"
cp -a "${COWRIE_HOME}/etc/cowrie.cfg" "${BACKUP_DIR}/"
cp -a "${COWRIE_HOME}/etc/userdb.txt" "${BACKUP_DIR}/" 2>/dev/null || true
cp -a "${COWRIE_HOME}/honeyfs" "${BACKUP_DIR}/" 2>/dev/null || true

echo "==> Installing banners (Bahasa Malaysia)"
mkdir -p "${COWRIE_HOME}/honeyfs/etc" "${COWRIE_HOME}/honeyfs/home/deploy"
cp "${STAGE}/etc-motd" "${COWRIE_HOME}/honeyfs/etc/motd"
cp "${STAGE}/etc-issue" "${COWRIE_HOME}/honeyfs/etc/issue"
cp "${STAGE}/passwd"   "${COWRIE_HOME}/honeyfs/etc/passwd"
cp "${STAGE}/group"    "${COWRIE_HOME}/honeyfs/etc/group"

echo "==> Installing userdb (Malaysian-style accounts)"
cp "${STAGE}/userdb.txt" "${COWRIE_HOME}/etc/userdb.txt"

echo "==> Installing decoy home directories"
cp "${STAGE}/home-deploy-bash_history" "${COWRIE_HOME}/honeyfs/home/deploy/.bash_history"
cp "${STAGE}/home-deploy-bashrc"       "${COWRIE_HOME}/honeyfs/home/deploy/.bashrc"
cp "${STAGE}/home-deploy-env"          "${COWRIE_HOME}/honeyfs/home/deploy/.env"
cp "${STAGE}/home-deploy-sudoers"      "${COWRIE_HOME}/honeyfs/home/deploy/.sudo_as_admin_successful"
cp "${STAGE}/home-deploy-ssh_config"   "${COWRIE_HOME}/honeyfs/home/deploy/.ssh/config"

# Fake private key as a lure (empty dud key)
echo "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn
NhAAAAAwEAAQAAAEA...dud-key-silang-data-tidak-sah...
-----END OPENSSH PRIVATE KEY-----" > "${COWRIE_HOME}/honeyfs/home/deploy/.ssh/id_rsa_sandaran"

echo "==> Merging cowrie.cfg persona overrides"
python3 - "$STAGE/cowrie.cfg.persona" "${COWRIE_HOME}/etc/cowrie.cfg" <<'PYEOF'
import os
import re
import sys

persona_path, cfg_path = sys.argv[1], sys.argv[2]


def expand(value: str) -> str:
    return re.sub(r"\$\{(\w+)\}",
                  lambda m: os.environ.get(m.group(1), m.group(0)), value)

import configparser
parser = configparser.ConfigParser(interpolation=None)
parser.optionxform = str
parser.read(cfg_path, encoding="utf-8")

persona = configparser.ConfigParser(interpolation=None)
persona.optionxform = str
persona.read(persona_path, encoding="utf-8")

for section in persona.sections():
    if not parser.has_section(section):
        parser.add_section(section)
    for key, value in persona.items(section):
        parser.set(section, key, expand(value))

with open(cfg_path, "w", encoding="utf-8") as fh:
    parser.write(fh)
print("    cowrie.cfg merged")
PYEOF

echo "==> Fixing ownership"
chown -R cowrie:cowrie "${COWRIE_HOME}/etc" "${COWRIE_HOME}/honeyfs"

echo
echo "DONE. Restart cowrie to apply:"
echo "  sudo systemctl restart cowrie   (or: sudo -u cowrie ${COWRIE_HOME}/bin/cowrie start)"
echo "Then verify with: ssh -p 2222 root@localhost  (try password 'root')"
