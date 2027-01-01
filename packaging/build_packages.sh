#!/bin/bash
# build_packages.sh — produce deb + static tarball (and stage rpm sources).
# deb build needs only dpkg-deb; rpm build needs rpmbuild (skipped with a
# notice when absent); no network access required.
set -eu
SRC="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$SRC/dist}"
VERSION="$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$SRC/shared.py" | head -1)"
[ -n "$VERSION" ] || { echo "cannot read VERSION from shared.py" >&2; exit 1; }
PKG="shomescale-$VERSION"
STAGE="$OUT/$PKG"
rm -rf "$OUT/$PKG" "$OUT/shomescale_${VERSION}_all.deb" \
       "$OUT/shomescale-$VERSION.tar.gz"
mkdir -p "$OUT"

# ---- staged install tree --------------------------------------------------
bash "$SRC/packaging/install-tree.sh" "$STAGE"

# ---- static tarball -------------------------------------------------------
( cd "$STAGE" && tar czf "$OUT/shomescale-$VERSION.tar.gz" . )
cat > "$OUT/README-tarball.txt" <<EOF
Static shomescale $VERSION bundle.
  tar xzf shomescale-$VERSION.tar.gz -C /            # lays out /usr, /etc, /var
  systemctl daemon-reload
  shomescale register --server HOST --name NODE
  systemctl enable --now shomescaled
  systemctl start shomescale-online.target   # or: shomescale wait
EOF

# ---- deb -------------------------------------------------------------------
if command -v dpkg-deb >/dev/null 2>&1; then
    mkdir -p "$STAGE/DEBIAN"
    # shared.VERSION is the single release source; stamp the Debian control
    # template from it so package metadata can never drift from the binary.
    sed "s/^Version:.*/Version: ${VERSION}/" \
        "$SRC/packaging/debian/control" > "$STAGE/DEBIAN/control"
    for s in preinst postinst prerm postrm; do
        [ -f "$SRC/packaging/debian/$s" ] && install -m 0755 \
            "$SRC/packaging/debian/$s" "$STAGE/DEBIAN/$s"
    done
    dpkg-deb --root-owner-group --build "$STAGE" \
        "$OUT/shomescale_${VERSION}_all.deb" >/dev/null
    echo "built $OUT/shomescale_${VERSION}_all.deb"
else
    echo "dpkg-deb not found: skipped deb" >&2
fi

# ---- rpm source tree (build only when rpmbuild exists) ---------------------
mkdir -p "$OUT/rpm/SOURCES" "$OUT/rpm/SPECS"
bash "$SRC/packaging/install-tree.sh" "$OUT/rpm/SOURCES/tree-$VERSION"
install -m 0644 "$SRC/packaging/install-tree.sh" "$OUT/rpm/SOURCES/install-tree.sh"
sed "s/^Version:.*/Version:        ${VERSION}/" \
    "$SRC/packaging/rpm/shomescale.spec" > "$OUT/rpm/SPECS/shomescale.spec"
if command -v rpmbuild >/dev/null 2>&1; then
    echo "rpmbuild found: run rpmbuild -bb --define '_topdir $OUT/rpm' $OUT/rpm/SPECS/shomescale.spec"
else
    echo "rpmbuild not found: staged rpm sources only (spec unverified on this host)" >&2
fi
rm -rf "$STAGE"
echo "artifacts in $OUT"
