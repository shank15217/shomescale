#!/bin/bash
# install-tree.sh DESTROOT — lay out the shomescale fileset under DESTROOT.
# Shared by the deb builder and the rpm spec (single source of truth).
set -eu
DEST="${1:?usage: install-tree.sh DESTROOT}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"   # repo root

mk() { mkdir -p "$DEST/$1"; }
ins() { install -m 0644 "$@"; }

mk usr/lib/shomescale
mk usr/bin
mk usr/lib/systemd/system
mk usr/share/shomescale/sshd
mk etc/default
mk var/lib/shomescale

# Runtime modules (stdlib-only; no site-packages needed on target)
for m in server.py client.py client_daemon.py client_dns.py \
         client_resolvers.py client_wireguard.py client_features.py \
         client_nat.py client_path.py client_router.py client_routes.py \
         shared.py shomescale_dns.py shomescale_protocol.py \
         shomescale_rotation.py shomescale_state.py \
         shomescale_lifecycle.py shomescale_store.py \
         shomescale_store_acls.py shomescale_web.py shomescaled.py; do
    [ -f "$SRC/$m" ] && install -m 0644 "$SRC/$m" "$DEST/usr/lib/shomescale/"
done

# Console scripts: thin wrappers, stdlib-only, fixed sys.path
cat > "$DEST/usr/bin/shomescale" <<'EOF'
#!/usr/bin/python3
import sys
sys.path.insert(0, "/usr/lib/shomescale")
from client import main
main()
EOF
cat > "$DEST/usr/bin/shomescaled" <<'EOF'
#!/usr/bin/python3
import sys
sys.path.insert(0, "/usr/lib/shomescale")
from shomescaled import main
main()
EOF
chmod 0755 "$DEST/usr/bin/shomescale" "$DEST/usr/bin/shomescaled"

install -m 0644 "$SRC/packaging/systemd/shomescaled.service"       "$DEST/usr/lib/systemd/system/"
install -m 0644 "$SRC/packaging/systemd/shomescale-online.service" "$DEST/usr/lib/systemd/system/"
install -m 0644 "$SRC/packaging/systemd/shomescale-online.target"  "$DEST/usr/lib/systemd/system/"
install -m 0644 "$SRC/packaging/sshd/shomescale.conf"              "$DEST/usr/share/shomescale/sshd/"
install -m 0644 "$SRC/packaging/sshd/shomescale.conf.disabled"     "$DEST/usr/share/shomescale/sshd/"
install -m 0644 "$SRC/packaging/etc-default-shomescaled"           "$DEST/etc/default/shomescaled"
