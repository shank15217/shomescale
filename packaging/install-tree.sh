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

# Runtime modules (stdlib-only; no site-packages needed on target).
# Derived from the source tree: every top-level *.py is a runtime module of
# the flat-layout repo, so new modules ship without editing this script.
# (t_901c026e: the old explicit 25-name list missed 41/62 modules and the
# staged tree died with ModuleNotFoundError: shomescale_audit.)
shopt -s nullglob
installed=0
for f in "$SRC"/*.py; do
    install -m 0644 "$f" "$DEST/usr/lib/shomescale/"
    installed=$((installed + 1))
done
if [ "$installed" -lt 60 ]; then
    echo "install-tree.sh: only $installed top-level modules found in $SRC — wrong source tree?" >&2
    exit 1
fi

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
cat > "$DEST/usr/bin/shomescale-server" <<'EOF'
#!/usr/bin/python3
import sys
sys.path.insert(0, "/usr/lib/shomescale")
from server import main
main()
EOF
chmod 0755 "$DEST/usr/bin/shomescale" "$DEST/usr/bin/shomescaled" "$DEST/usr/bin/shomescale-server"

install -m 0644 "$SRC/packaging/systemd/shomescaled.service"       "$DEST/usr/lib/systemd/system/"
install -m 0644 "$SRC/packaging/systemd/shomescale-online.service" "$DEST/usr/lib/systemd/system/"
install -m 0644 "$SRC/packaging/systemd/shomescale-online.target"  "$DEST/usr/lib/systemd/system/"
install -m 0644 "$SRC/packaging/systemd/shomescale-server.service" "$DEST/usr/lib/systemd/system/"
install -m 0644 "$SRC/packaging/sshd/shomescale.conf"              "$DEST/usr/share/shomescale/sshd/"
install -m 0644 "$SRC/packaging/sshd/shomescale.conf.disabled"     "$DEST/usr/share/shomescale/sshd/"
install -m 0644 "$SRC/packaging/etc-default-shomescaled"           "$DEST/etc/default/shomescaled"
install -m 0644 "$SRC/packaging/etc-default-shomescale-server"     "$DEST/etc/default/shomescale-server"
