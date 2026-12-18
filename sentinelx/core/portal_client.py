"""Connexió amb el portal de clients d'Argos Cyber Defense (API REST de la web).

SentinelX treballa amb els mateixos expedients que el portal: un administrador hi inicia la
sessió amb el seu usuari de la web, obre l'expedient d'una empresa (i, si n'hi ha, l'auditoria
anterior per fer-ne la reauditoria) i hi desa els resultats de l'auditoria.

Punts de l'API (tots retornen JSON amb el camp "ok"):
  POST   /api/v1/sessio.php       inicia la sessió (correu i contrasenya d'administrador)
  DELETE /api/v1/sessio.php       tanca la sessió
  GET    /api/v1/estat.php        comprova la sessió
  GET    /api/v1/empreses.php     empreses client actives
  GET    /api/v1/expedients.php   expedients (i detall amb l'historial d'auditories)
  POST   /api/v1/expedients.php   crea un expedient
  GET    /api/v1/informes.php     auditories (i dades completes d'una auditoria)
  POST   /api/v1/informes.php     desa una auditoria (nova o actualització d'un esborrany)

Si alguna cosa entre SentinelX i el portal (un servidor intermediari, un tallafocs o una
verificació antirobots) retorna una pàgina en lloc de la resposta de l'API, es llança
PortalBlockedError i es pot fer servir el mode fitxer (core/expedient_io.py).
"""
import base64
import json
import os
import sys
from urllib.parse import urlparse

import requests

from core import tls

API_PREFIX = "/api/v1"
DEFAULT_TIMEOUT = 60
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}

# Senyals de les pàgines de verificació antirobots (Cloudflare i similars) que poden arribar en lloc de l'API
BLOCK_MARKERS = ("this site requires javascript", "checking your browser", "cf-chl", "challenge-platform",
                 "just a moment...", "attention required!")


class PortalError(Exception):
    """Error de comunicació amb el portal, amb un missatge apte per mostrar a l'usuari."""

    def __init__(self, message="", code=""):
        super().__init__(message)
        self.code = code  # codi d'error de l'API (p. ex. "cal_2fa"), buit si l'error no ve del portal


class PortalAuthError(PortalError):
    """La sessió ha caducat o les credencials no són vàlides."""


class PortalBlockedError(PortalError):
    """Una verificació antirobots o un servidor intermediari ha retornat una pàgina en lloc de l'API."""


# ------------------------------------------------------------------ #
# Configuració desada (adreça del portal i darrer correu; mai la contrasenya)
# ------------------------------------------------------------------ #
def settings_path():
    """Fitxer de configuració del portal dins del perfil de l'usuari."""
    if sys.platform.startswith("win"):
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
        return os.path.join(base, "SentinelX", "portal.json")
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "sentinelx", "portal.json")


def load_settings():
    try:
        with open(settings_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_settings(settings):
    """Desa la configuració amb permisos 600 (només la pot llegir el propietari)."""
    path = settings_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(settings, f, ensure_ascii=False, indent=2)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # a Windows els permisos els gestiona el perfil de l'usuari
    return path


def normalize_base_url(url):
    """Valida l'adreça del portal i n'exigeix HTTPS (excepte en proves locals)."""
    url = (url or "").strip().rstrip("/")
    if url and "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise PortalError("L'adreça del portal no és vàlida (exemple: https://argoscyberdefense.tech).")
    if parsed.scheme == "http" and parsed.hostname not in LOCAL_HOSTS:
        raise PortalError("Per seguretat, el portal s'ha de fer servir per HTTPS: les credencials viatjarien sense xifrar.")
    return url


# ------------------------------------------------------------------ #
# Client de l'API
# ------------------------------------------------------------------ #
class PortalClient:
    def __init__(self, base_url, token="", user_agent="SentinelX", timeout=DEFAULT_TIMEOUT):
        self.base_url = normalize_base_url(base_url)
        self.token = (token or "").strip()
        self.user_agent = user_agent
        self.timeout = timeout
        self.user = None
        self.expires_at = ""

    @property
    def logged_in(self):
        return bool(self.token)

    def _request(self, method, endpoint, payload=None, params=None, auth=True):
        url = f"{self.base_url}{API_PREFIX}/{endpoint}"
        headers = {"Accept": "application/json", "User-Agent": self.user_agent}
        if auth:
            if not self.token:
                raise PortalAuthError("Cal iniciar la sessió al portal.")
            headers["Authorization"] = f"Bearer {self.token}"
            # Alguns hostings compartits no passen la capçalera Authorization a PHP
            headers["X-Argos-Token"] = self.token
        try:
            # Sense seguir redireccions: un POST redirigit es convertiria en GET i les
            # credencials podrien acabar en un altre servidor.
            response = tls.request(
                method, url, headers=headers, json=payload, params=params, timeout=self.timeout,
                allow_redirects=False,
            )
        except requests.exceptions.SSLError as exc:
            raise PortalError(
                "No s'ha pogut verificar el certificat HTTPS del portal. Comproveu que el certificat SSL "
                "de la web està instal·lat i actiu. Si us connecteu des d'una xarxa que inspecciona el "
                "trànsit HTTPS (per exemple, la d'un centre educatiu o d'una empresa), el certificat que "
                f"arriba no és el del portal: proveu-ho des d'una altra xarxa. Detall: {exc}"
            ) from exc
        except requests.exceptions.Timeout as exc:
            raise PortalError("El portal no ha respost a temps. Torneu-ho a provar d'aquí a una estona.") from exc
        except requests.exceptions.ConnectionError as exc:
            raise PortalError(
                "No s'ha pogut connectar amb el portal. Comproveu l'adreça i la connexió a Internet."
            ) from exc
        except requests.exceptions.RequestException as exc:
            raise PortalError(f"Error de comunicació amb el portal: {exc}") from exc

        if 300 <= response.status_code < 400:
            location = response.headers.get("Location", "")
            raise PortalError(
                f"El portal redirigeix la petició a «{location}». Revisa l'adreça del portal (per exemple, sense «www»)."
            )

        try:
            data = response.json()
        except ValueError as exc:
            body = (response.text or "")[:4000].lower()
            if any(marker in body for marker in BLOCK_MARKERS):
                raise PortalBlockedError(
                    "La connexió amb el portal s'ha aturat en una verificació antirobots o en un servidor "
                    "intermediari de la xarxa. Torneu-ho a provar d'aquí a una estona o des d'una altra xarxa, "
                    "o feu servir el mode fitxer: descarregueu l'expedient des de la web i, en acabar, exporteu "
                    "l'auditoria i pugeu-la al portal."
                ) from exc
            raise PortalError(
                f"Resposta inesperada del servidor (HTTP {response.status_code}). "
                "Comproveu que l'adreça correspon al portal d'Argos."
            ) from exc

        if not response.ok or not isinstance(data, dict) or not data.get("ok"):
            error = data.get("error") if isinstance(data, dict) else None
            message = error.get("missatge") if isinstance(error, dict) else None
            message = message or f"El portal ha retornat un error (HTTP {response.status_code})."
            code = str(error.get("codi", "")) if isinstance(error, dict) else ""
            if response.status_code == 401:
                raise PortalAuthError(message, code)
            raise PortalError(message, code)
        return data

    # --- Sessió ---------------------------------------------------- #
    def login(self, email, password, device="", code=""):
        """Inicia la sessió amb un usuari administrador del portal.

        `code` és el codi de verificació en dos passos (aplicació d'autenticació o codi de
        recuperació). Si el compte el té activat i no s'envia, el portal respon amb el codi
        d'error "cal_2fa".
        """
        payload = {"email": email, "contrasenya": password, "equip": device}
        if code:
            payload["codi_2fa"] = code
        data = self._request("POST", "sessio.php", payload, auth=False)
        self.token = data.get("token", "")
        self.user = data.get("usuari") or {}
        self.expires_at = data.get("expira_el", "")
        return data

    def logout(self):
        if not self.token:
            return
        try:
            self._request("DELETE", "sessio.php")
        finally:
            self.token = ""
            self.user = None
            self.expires_at = ""

    def check(self):
        return self._request("GET", "estat.php")

    # --- Empreses i expedients ------------------------------------- #
    def list_companies(self):
        """Empreses client actives: llista de diccionaris {"id": ..., "nom": ...}."""
        return self._request("GET", "empreses.php").get("empreses", [])

    def list_expedients(self, company_id=None, state=None):
        params = {}
        if company_id:
            params["empresa_id"] = int(company_id)
        if state:
            params["estat"] = state
        return self._request("GET", "expedients.php", params=params).get("expedients", [])

    def get_expedient(self, expedient_id):
        """Detall d'un expedient amb l'historial d'auditories (de la més antiga a la més recent)."""
        return self._request("GET", "expedients.php", params={"id": int(expedient_id)}).get("expedient", {})

    def create_expedient(self, company_id, title, target="", notes=""):
        payload = {"empresa_id": int(company_id), "titol": title, "objectiu": target, "notes": notes}
        return self._request("POST", "expedients.php", payload).get("expedient", {})

    # --- Auditories ------------------------------------------------ #
    def get_report(self, report_id):
        """Auditoria completa (camp "dades" amb el mateix format que build_report_data)."""
        return self._request("GET", "informes.php", params={"id": int(report_id)}).get("informe", {})

    def save_audit(self, expedient_id, report_data, title="", publish=False, pdf_bytes=None, report_id=None,
                   draft_company_report=False):
        """Desa l'auditoria a l'expedient.

        Amb report_id s'actualitza aquest esborrany (sincronització automàtica); sense, se'n crea
        un de nou. Amb publish=True, el client la podrà consultar a l'Àrea de clients. Amb
        draft_company_report, el servidor en redacta l'informe per a l'empresa amb IA en segon pla.
        """
        payload = {
            "expedient_id": int(expedient_id),
            "titol": title,
            "estat": "publicat" if publish else "esborrany",
            "informe": report_data,
        }
        if report_id:
            payload["informe_id"] = int(report_id)
        if pdf_bytes:
            payload["pdf"] = base64.b64encode(pdf_bytes).decode("ascii")
        if draft_company_report:
            payload["redacta_empresa"] = True
        return self._request("POST", "informes.php", payload)
