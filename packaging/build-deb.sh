#!/bin/bash
# Genera dist/sentinelx_<versió>_amd64.deb: SentinelX amb el seu propi Python i totes les llibreries,
# enum4linux, polenum i theHarvester. Les eines del sistema (nmap, Samba, traceroute, ufw...) són
# dependències del paquet i les instal·la apt. Exploit-DB es descarrega des de la mateixa aplicació.
#
# Ús (des de l'arrel del repositori): packaging/build-deb.sh
# Cal: curl, git, dpkg-deb i uv (pip install uv).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=$(python3 -c "import json; print(json.load(open('$ROOT/sentinelx/data/branding.json'))['version'])")
PREFIX=/opt/sentinelx
STAGE="$ROOT/build/deb"
DEST="$STAGE$PREFIX"
OUT="$ROOT/dist/sentinelx_${VERSION}_amd64.deb"

# Python portable (python-build-standalone): no depèn de la versió de Python de la distribució
PBS_RELEASE=20261211
PBS_FILE="cpython-3.12.16+${PBS_RELEASE}-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
PBS_SHA256=cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56
ENUM4LINUX_VERSION=v0.9.1
POLENUM_VERSION=1.7
HARVESTER_VERSION=4.11.1

rm -rf "$STAGE"
mkdir -p "$DEST/app/tools/bin" "$ROOT/dist" "$ROOT/build/cache"

echo "==> Python ${PBS_FILE}"
TARBALL="$ROOT/build/cache/$PBS_FILE"
[ -f "$TARBALL" ] || curl -fsSL -o "$TARBALL" \
    "https://github.com/astral-sh/python-build-standalone/releases/download/${PBS_RELEASE}/${PBS_FILE//+/%2B}"
echo "${PBS_SHA256}  ${TARBALL}" | sha256sum -c --quiet
tar -xzf "$TARBALL" -C "$DEST"
PY="$DEST/python/bin/python3"
"$PY" -m pip install --quiet --no-cache-dir --disable-pip-version-check \
    $(grep -v '^pyinstaller' "$ROOT/sentinelx/requirements.txt") impacket

echo "==> SentinelX ${VERSION}"
tar -C "$ROOT/sentinelx" --exclude=venv --exclude=tools --exclude=__pycache__ --exclude='*.log' -cf - . \
    | tar -C "$DEST/app" -xf -
cp "$ROOT/LICENSE" "$DEST/"

echo "==> enum4linux ${ENUM4LINUX_VERSION}, polenum ${POLENUM_VERSION}, theHarvester ${HARVESTER_VERSION}"
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$ENUM4LINUX_VERSION" https://github.com/CiscoCXSecurity/enum4linux "$DEST/app/tools/enum4linux"
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$POLENUM_VERSION" https://github.com/Wh1t3Fox/polenum "$DEST/app/tools/polenum"
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$HARVESTER_VERSION" https://github.com/laramies/theHarvester "$DEST/app/tools/theHarvester"
# Mateix embolcall que crea core/enum4linux.py, amb rutes relatives al paquet
cat > "$DEST/app/tools/bin/polenum" <<'EOF'
#!/bin/sh
HERE=$(dirname "$(readlink -f "$0")")
printf '\n' | "$HERE/../../../python/bin/python3" "$HERE/../polenum/polenum.py" "$@" 2>/dev/null
EOF
chmod 755 "$DEST/app/tools/bin/polenum"
(cd "$DEST/app/tools/theHarvester" \
    && UV_PYTHON="$PY" UV_PYTHON_DOWNLOADS=never uv sync --quiet --no-dev --frozen --compile-bytecode)
rm -rf "$DEST/app/tools/"*/.git
# El navegador de playwright (uns 110 MB) només serveix per a les captures de pantalla de theHarvester (-s),
# que SentinelX no fa servir i que, a més, necessitarien «playwright install»
rm -rf "$DEST/app/tools/theHarvester/.venv/lib/python3.12/site-packages/playwright/driver/node"

echo "==> Rutes definitives"
# L'entorn de theHarvester i els scripts de pip apunten a la carpeta de muntatge: es reescriuen a /opt
grep -rlI --null "$STAGE" "$DEST" | xargs -0 -r sed -i "s#${STAGE}##g"
for link in "$DEST/app/tools/theHarvester/.venv/bin/"python*; do
    [ -L "$link" ] && ln -sfn "$(readlink "$link" | sed "s#${STAGE}##")" "$link"
done
"$PY" -m compileall -q "$DEST/app" -x 'tools/theHarvester' || true

echo "==> Integració amb l'escriptori"
mkdir -p "$STAGE/usr/bin" "$STAGE/usr/share/applications" "$STAGE/usr/share/icons/hicolor/256x256/apps" "$STAGE/DEBIAN"
cat > "$STAGE/usr/bin/sentinelx" <<EOF
#!/bin/sh
exec ${PREFIX}/python/bin/python3 ${PREFIX}/app/main.py "\$@"
EOF
chmod 755 "$STAGE/usr/bin/sentinelx"
cp "$ROOT/sentinelx/data/logo/argos-simbol_256px.png" "$STAGE/usr/share/icons/hicolor/256x256/apps/sentinelx.png"
cat > "$STAGE/usr/share/applications/sentinelx.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=SentinelX Audit Suite
GenericName=Auditoria de seguretat de xarxa
Comment=Auditoria de seguretat de xarxes i sistemes (Argos Cyber Defense)
Exec=sentinelx
Icon=sentinelx
Terminal=false
Categories=Network;Security;System;
Keywords=nmap;auditoria;seguretat;vulnerabilitats;CVE;SMB;SSH;
StartupWMClass=Sentinelx
EOF

cat > "$STAGE/DEBIAN/control" <<EOF
Package: sentinelx
Version: ${VERSION}
Architecture: amd64
Maintainer: Argos Cyber Defense <info@argoscyberdefense.tech>
Installed-Size: $(du -sk "$STAGE" | cut -f1)
Depends: nmap, smbclient, samba-common-bin, traceroute, iproute2, iputils-ping, perl, ufw, openssh-client, libx11-6
Recommends: pkexec | policykit-1
Section: net
Priority: optional
Homepage: https://argoscyberdefense.tech/sentinelx/manual/
Description: Auditoria de seguretat de xarxes i sistemes
 SentinelX Audit Suite descobreix equips i serveis amb nmap, correlaciona les
 versions amb vulnerabilitats conegudes (CVE), audita servidors SSH, enumera
 equips Windows i Samba i genera informes en HTML, PDF, JSON i CSV.
 Inclou el seu propi Python, enum4linux, polenum i theHarvester.
EOF

dpkg-deb --root-owner-group -Zxz --build "$STAGE" "$OUT" >/dev/null
echo "==> $OUT ($(du -h "$OUT" | cut -f1))"
