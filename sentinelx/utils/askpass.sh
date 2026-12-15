#!/bin/sh
# Programa SUDO_ASKPASS de SentinelX: obre la finestra de contrasenya amb el mateix Python de l'aplicació
exec "${SENTINELX_PYTHON:-python3}" "$(dirname "$(readlink -f "$0")")/askpass.py" "$@"
