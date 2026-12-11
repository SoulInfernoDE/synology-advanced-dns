#!/bin/bash
# Prints one-liners for the NAS admin (same approach as the snapshot access
# of other projects):
#  1. grant: temporary admin account "advdiag" with a random, never shown
#     password and an SSH key that only works from the given IP and can only
#     run advdns-diag.sh, whose SHA-256 is pinned in sudoers (sudo checks it)
#  2. update: pins the SHA-256 of a changed advdns-diag.sh
#  3. revoke: removes account, home and sudoers rule again; fixed paths only,
#     never a variable next to rm -rf (an empty one would remove all homes)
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
sudo bash -c 'synouser --add advdiag "\$(openssl rand -base64 33)aA1!" "temporary Advanced DNS diagnosis" 0 "" 0 && synogroup --memberadd administrators advdiag >/dev/null; id -Gn advdiag | grep -qw administrators && mkdir -p /var/services/homes/advdiag/.ssh && echo "from=\"$IP\",restrict,command=\"cat > /var/services/homes/advdiag/advdns-diag.sh && chmod 700 /var/services/homes/advdiag/advdns-diag.sh && exec sudo -n /var/services/homes/advdiag/advdns-diag.sh\" $KEY" > /var/services/homes/advdiag/.ssh/authorized_keys && chown -R advdiag:users /var/services/homes/advdiag/ && chmod 700 /var/services/homes/advdiag /var/services/homes/advdiag/.ssh && chmod 600 /var/services/homes/advdiag/.ssh/authorized_keys && echo "advdiag ALL=(root) NOPASSWD: sha256:$HASH /var/services/homes/advdiag/advdns-diag.sh" > /etc/sudoers.d/advdiag && chmod 440 /etc/sudoers.d/advdiag && echo "access granted for advdiag"'

# update pinned script hash
sudo sed -i 's/sha256:[0-9a-f]*/sha256:$HASH/' /etc/sudoers.d/advdiag

# revoke (three separate commands with fixed paths, no variables next to rm -rf)
sudo synouser --del advdiag
sudo rm -f /etc/sudoers.d/advdiag
sudo rm -rf /var/services/homes/advdiag
EOF
