"""Versions noves de SentinelX a GitHub Releases: comprovació, descàrrega i instal·lació del .deb."""
import hashlib
import os
import re
import subprocess
import tempfile

import requests

RELEASES_API = "https://api.github.com/repos/razvan-ng/argos-cyber-defense/releases/latest"
RELEASES_PAGE = "https://github.com/razvan-ng/argos-cyber-defense/releases/latest"
DEB_PREFIX = "/opt/sentinelx/"  # on instal·la SentinelX el paquet .deb
LAUNCHER = "/usr/bin/sentinelx"


class UpdateCheckError(Exception):
    pass


def parse_version(text):
    """«v2.0.1» → (2, 0, 1). Les parts no numèriques s'ignoren."""
    return tuple(int(part) for part in re.findall(r"\d+", text or "")[:3]) or (0,)


def check_latest(current_version, timeout=8):
    """Consulta l'última versió publicada. Retorna {"latest", "newer", "url", "notes"}."""
    try:
        response = requests.get(
            RELEASES_API, timeout=timeout,
            headers={"Accept": "application/vnd.github+json", "User-Agent": f"SentinelX/{current_version}"},
        )
    except requests.exceptions.RequestException as exc:
        raise UpdateCheckError(f"No s'ha pogut consultar GitHub: {exc}") from exc
    if response.status_code == 404:
        raise UpdateCheckError("Encara no s'ha publicat cap versió a GitHub.")
    if not response.ok:
        raise UpdateCheckError(f"GitHub ha respost amb l'error HTTP {response.status_code}.")
    try:
        data = response.json()
    except ValueError as exc:
        raise UpdateCheckError("Resposta inesperada de GitHub.") from exc

    latest = (data.get("tag_name") or "").lstrip("vV")
    deb = next((a for a in data.get("assets") or [] if a.get("name") == f"sentinelx_{latest}_amd64.deb"), None)
    return {
        "latest": latest,
        "newer": parse_version(latest) > parse_version(current_version),
        "url": data.get("html_url") or RELEASES_PAGE,
        "notes": (data.get("body") or "")[:1500],
        "deb": deb and {"url": deb["browser_download_url"], "size": deb.get("size") or 0,
                        "sha256": (deb.get("digest") or "").removeprefix("sha256:")},
    }


def installed_from_deb():
    """SentinelX s'executa des del paquet .deb (i, per tant, es pot actualitzar sol)."""
    return os.path.abspath(__file__).startswith(DEB_PREFIX)


def download_deb(deb, on_progress=None):
    """Descarrega el .deb a una carpeta temporal i en comprova el SHA-256. Retorna la ruta."""
    folder = tempfile.mkdtemp(prefix="sentinelx-")
    os.chmod(folder, 0o755)  # apt el llegeix amb l'usuari _apt
    path = os.path.join(folder, deb["url"].rsplit("/", 1)[-1])
    digest = hashlib.sha256()
    done = 0
    try:
        with requests.get(deb["url"], stream=True, timeout=30, headers={"User-Agent": "SentinelX"}) as response:
            response.raise_for_status()
            with open(path, "wb") as handle:
                for chunk in response.iter_content(1 << 20):
                    handle.write(chunk)
                    digest.update(chunk)
                    done += len(chunk)
                    if on_progress and deb["size"]:
                        on_progress(done / deb["size"])
    except (requests.exceptions.RequestException, OSError) as exc:
        raise UpdateCheckError(f"No s'ha pogut descarregar la versió nova: {exc}") from exc
    if deb["sha256"] and digest.hexdigest() != deb["sha256"]:
        os.remove(path)
        raise UpdateCheckError("El fitxer descarregat no coincideix amb el publicat a GitHub. No s'ha instal·lat res.")
    os.chmod(path, 0o644)
    return path


def install_deb(path):
    """Instal·la el .deb amb apt. pkexec demana la contrasenya d'administrador en una finestra."""
    try:
        result = subprocess.run(["pkexec", "apt-get", "install", "-y", path], capture_output=True, text=True,
                                timeout=1800, check=False)
    except FileNotFoundError as exc:
        raise UpdateCheckError(f"No es troba pkexec. Instal·leu-la des d'un terminal: sudo apt install {path}") from exc
    except subprocess.TimeoutExpired as exc:
        raise UpdateCheckError("La instal·lació ha trigat massa. Comproveu-ho amb «sudo apt install -f».") from exc
    if result.returncode in (126, 127):
        raise UpdateCheckError("No s'ha autoritzat la instal·lació. SentinelX continua amb la versió actual.")
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip().splitlines()[-1:] or [""]
        raise UpdateCheckError(f"apt no ha pogut instal·lar la versió nova. {detail[0]}".strip())
