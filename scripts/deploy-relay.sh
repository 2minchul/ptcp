#!/usr/bin/env bash
# Install or update the relay as a systemd service on an Ubuntu ARM64 server.
#   scripts/deploy-relay.sh <ssh target> [port] [allowed source IP]...
# Needs dist/ptcp-linux-arm64 and a local ptcp config (for the relay key).
# Without source IPs the port is open to everyone and only the key protects it.
set -euo pipefail
cd "$(dirname "$0")/.."
target=$1 port=${2:-8443}
shift $(($# > 2 ? 2 : $#))
ptcp=${PTCP:-ptcp}

# Everything goes over one SSH connection: some firewalls cut off a client
# that opens several in a row.
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
(umask 077; "$ptcp" relay-key > "$dir/relay.key")
cp dist/ptcp-linux-arm64 "$dir/ptcp"
cat > "$dir/install.sh" <<'REMOTE'
set -euo pipefail
port=$1; shift
cd "$(dirname "$0")"
id ptcp >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin ptcp
install -m 755 ptcp /usr/local/bin/ptcp
install -d -m 750 -o root -g ptcp /etc/ptcp
install -m 640 -o root -g ptcp relay.key /etc/ptcp/relay.key
cat > /etc/systemd/system/ptcp-relay.service <<UNIT
[Unit]
Description=ptcp relay
After=network-online.target
Wants=network-online.target

[Service]
User=ptcp
Group=ptcp
ExecStart=/usr/local/bin/ptcp relay --listen :$port --key-file /etc/ptcp/relay.key
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT

# Same rules in the running firewall and in the file loaded at boot, both
# placed before the final REJECT. Rules from an earlier run are replaced.
file=/etc/iptables/rules.v4
cp "$file" "$file.bak-ptcp-$(date +%Y%m%d%H%M%S)"
sed -i '/--comment ptcp-relay/d' "$file"
iptables -S INPUT | sed -n '/--comment ptcp-relay/s/^-A/-D/p' | while read -r rule; do iptables $rule; done
[ $# -gt 0 ] || set -- 0.0.0.0/0
for src in "$@"; do
  rule="-p tcp -s $src --dport $port -m comment --comment ptcp-relay -j ACCEPT"
  line=$(iptables -L INPUT --line-numbers -n | awk '$2=="REJECT"{print $1; exit}')
  iptables -I INPUT ${line:-1} $rule
  sed -i "0,/^-A INPUT .*-j REJECT/s|^-A INPUT .*-j REJECT|-A INPUT $rule\n&|" "$file"
done
grep -q -- '--comment ptcp-relay' "$file" || { echo "could not add the rule to $file" >&2; exit 1; }
iptables-restore --test "$file"

systemctl daemon-reload
systemctl enable ptcp-relay
systemctl restart ptcp-relay
sleep 1
systemctl --no-pager --lines=3 status ptcp-relay
REMOTE
tar -cf - -C "$dir" relay.key ptcp install.sh | ssh "$target" "d=\$(mktemp -d) && tar -xf - -C \$d && sudo bash \$d/install.sh $port $*; r=\$?; rm -rf \$d; exit \$r"
