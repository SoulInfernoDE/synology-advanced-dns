#!/bin/bash
# Prints one-liners for the NAS admin (same approach as the snapshot access
# of other projects):
#  1. grant: temporary admin account "advdiag" with a random, never shown
#     password and an SSH key that only works from the given IP and can only
#     run advdns-diag.sh, whose SHA-256 is pinned in sudoers (sudo checks it)
#  2. update: pins the SHA-256 of a changed advdns-diag.sh
#  3. revoke: removes account, home and sudoers rule again
#
# Usage: make-diag-access.sh <allowed-source-ip> [pubkey-file]
# Then:  ssh -T -p <port> advdiag@<nas> < tools/advdns-diag.sh
set -eu
IP=${1:?allowed source IP}
KEYFILE=${2:-$HOME/.ssh/id_ed25519.pub}
DIR=$(cd "$(dirname "$0")" && pwd)
HASH=$(sha256sum "$DIR/advdns-diag.sh" | cut -d' ' -f1)
KEY=$(awk '{print $1" "$2" advdns-diag"}' "$KEYFILE")

cat <<EOF
# grant
sudo bash -c 'U=advdiag; H=\$(readlink -f /var/services/homes)/\$U; F=\$H/advdns-diag.sh; synouser --add \$U "\$(openssl rand -base64 33)aA1!" "temporary Advanced DNS diagnosis" 0 "" 0 && synogroup --memberadd administrators \$U >/dev/null; id -Gn \$U | grep -qw administrators && mkdir -p \$H/.ssh && echo "from=\"$IP\",restrict,command=\"cat > \$F && chmod 700 \$F && exec sudo -n \$F\" $KEY" > \$H/.ssh/authorized_keys && chown -R \$U:users \$H && chmod 700 \$H \$H/.ssh && chmod 600 \$H/.ssh/authorized_keys && echo "\$U ALL=(root) NOPASSWD: sha256:$HASH \$F" > /etc/sudoers.d/\$U && chmod 440 /etc/sudoers.d/\$U && echo "access granted for \$U"'

# update pinned script hash
sudo sed -i 's/sha256:[0-9a-f]*/sha256:$HASH/' /etc/sudoers.d/advdiag

# revoke
sudo bash -c 'U=advdiag; synouser --del \$U; rm -f /etc/sudoers.d/\$U; rm -rf "\$(readlink -f /var/services/homes)/\$U"; echo "access revoked"'
EOF
