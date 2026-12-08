#!/usr/bin/env bash
# Set up a fresh Ubuntu 24.04 server as patcoin's public seed node and website.
#
#   sudo bash deploy/setup.sh patcoin.example https://github.com/you/patcoin.git
#
# Run it from a checkout of the code. It installs Caddy (automatic HTTPS), copies the
# code to /opt/patcoin, runs the node and website as an unprivileged "patcoin" user
# under systemd, and opens only SSH, HTTP and HTTPS in the firewall.
# Safe to run again after `git pull` to deploy a new version.
set -euo pipefail

DOMAIN="${1:?usage: setup.sh <domain> [repo-url]}"
REPO="${2:-}"
if ! [[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
  echo "domain must be lowercase letters, digits, dots and dashes" >&2; exit 1
fi
if [[ -n "$REPO" && ! "$REPO" =~ ^https://[A-Za-z0-9./_-]+$ ]]; then
  echo "repo must be an https URL" >&2; exit 1
fi
if [[ $EUID -ne 0 ]]; then echo "run with sudo" >&2; exit 1; fi
SRC="$(cd "$(dirname "$0")/.." && pwd)"

echo "== packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q python3 caddy ufw unattended-upgrades rsync
python3 -c 'import sys; assert sys.version_info >= (3, 10), "need Python 3.10+"'

echo "== user and code"
id patcoin >/dev/null 2>&1 || useradd --system --home /var/lib/patcoin --shell /usr/sbin/nologin patcoin
install -d -o patcoin -g patcoin -m 700 /var/lib/patcoin
rsync -a --delete --exclude .git --exclude '__pycache__' --exclude tests "$SRC/" /opt/patcoin/
chown -R root:root /opt/patcoin
chmod -R go-w /opt/patcoin

echo "== services"
HARDENING='User=patcoin
Group=patcoin
WorkingDirectory=/opt/patcoin
Environment=PYTHONPATH=/opt/patcoin
Environment=PYTHONUNBUFFERED=1
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/patcoin
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077'

cat > /etc/systemd/system/patcoin-node.service <<EOF
[Unit]
Description=patcoin full node (seed)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 -m patcoin --datadir /var/lib/patcoin node --bind 127.0.0.1 --trust-proxy
MemoryMax=3G
$HARDENING

[Install]
WantedBy=multi-user.target
EOF

REPO_ARG=""
[[ -n "$REPO" ]] && REPO_ARG="--repo $REPO"
cat > /etc/systemd/system/patcoin-site.service <<EOF
[Unit]
Description=patcoin public website
After=patcoin-node.service
Wants=patcoin-node.service

[Service]
ExecStart=/usr/bin/python3 -m patcoin site --bind 127.0.0.1 --port 8080 --domain $DOMAIN $REPO_ARG --trust-proxy
MemoryMax=512M
$HARDENING

[Install]
WantedBy=multi-user.target
EOF

echo "== web server (HTTPS certificates are automatic)"
sed "s/{{DOMAIN}}/$DOMAIN/g" "$SRC/deploy/Caddyfile" > /etc/caddy/Caddyfile
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile

echo "== firewall"
ufw allow OpenSSH
ufw allow 80/tcp
ufw allow 443/tcp
ufw --force enable

echo "== automatic security updates"
dpkg-reconfigure -f noninteractive unattended-upgrades

systemctl daemon-reload
systemctl enable --now patcoin-node patcoin-site
systemctl restart patcoin-node patcoin-site
systemctl reload caddy || systemctl restart caddy

echo
echo "Done. In a minute or two (once DNS points here and the certificate is issued):"
echo "  website:   https://$DOMAIN/"
echo "  seed node: https://$DOMAIN/p2p   (others run: python3 -m patcoin node --peer https://$DOMAIN/p2p)"
echo "Check with: systemctl status patcoin-node patcoin-site caddy"
