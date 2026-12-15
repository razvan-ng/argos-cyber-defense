#!/bin/bash
# Prova el .deb en un Ubuntu net (s'executa dins d'un contenidor ubuntu:24.04 al workflow de release):
#   docker run --rm -v "$PWD:/src" -w /src ubuntu:24.04 bash packaging/test-deb.sh
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq ./dist/sentinelx_*_amd64.deb xvfb xauth >/dev/null
echo "==> Paquet instal·lat amb les seves dependències"

PY=/opt/sentinelx/python/bin/python3
cd /opt/sentinelx/app
"$PY" -c "import customtkinter, impacket, nmap, psutil, reportlab, requests, shodan, ssh_audit, tkinter"
test -x utils/bin/sudo && test -x utils/askpass.sh || { echo "Falta la finestra de contrasenya de sudo"; exit 1; }
"$PY" - <<'EOF'
from core import enum4linux, exploitdb, harvester
from core.dependency_check import run_health_check, run_optional_check
from core.exploit_intel import ExploitIntelligence

_, missing = run_health_check()
assert not missing, f"falten eines obligatòries: {missing}"
optional, _ = run_optional_check()
missing = [tool for tool, info in optional.items() if not info["available"] and tool != "searchsploit"]
assert not missing, f"falten eines opcionals: {missing}"
assert enum4linux.polenum_available(), "polenum no es troba"
assert harvester.supported_sources(harvester.find_executable()), "theHarvester no respon"
print(exploitdb.install_or_update())
assert ExploitIntelligence().search_cve("CVE-2015-0240"), "searchsploit no troba resultats"
print("==> Eines, theHarvester, polenum i Exploit-DB correctes")
EOF

mkdir -p /tmp/home
set +e
HOME=/tmp/home timeout 20 xvfb-run -a sentinelx
code=$?
set -e
[ "$code" = 124 ] || { echo "SentinelX s'ha tancat sol (codi $code)"; exit 1; }
echo "==> La interfície s'obre i continua oberta"
