"""Emmagatzematge segur de la configuració de Telegram (token del bot i ID del xat).

Ordre de prioritat per obtenir el token:
  1. Variable d'entorn SENTINELX_TELEGRAM_TOKEN (servidors, CI, execució desatesa).
  2. Clauer del sistema operatiu mitjançant `keyring` (GNOME Keyring / KWallet a
     Linux, Credential Manager a Windows, Keychain a macOS): el token queda xifrat
     amb la sessió de l'usuari.
  3. Si no hi ha clauer disponible, fitxer ~/.config/sentinelx/telegram.json amb
     permisos 600 (només el pot llegir el propietari).

La resta d'opcions (ID del xat, enviament automàtic...) no són secretes i es desen
al mateix fitxer JSON, sempre amb permisos 600. El token mai s'escriu al codi
ni al repositori.
"""
import json
import os

from core.portal_client import settings_path as portal_settings_path

try:
    import keyring
    from keyring.errors import KeyringError
except ImportError:  # el programa funciona igualment sense la biblioteca
    keyring = None
    KeyringError = Exception

TOKEN_ENV = "SENTINELX_TELEGRAM_TOKEN"
CHAT_ENV = "SENTINELX_TELEGRAM_CHAT_ID"
KEYRING_SERVICE = "SentinelX-Telegram"
KEYRING_USER = "bot_token"

DEFAULTS = {
    "chat_id": "",
    "chat_name": "",
    "auto_send": True,          # enviar el resum en acabar cada auditoria
    "attach_pdf": False,        # adjuntar l'informe PDF complet als enviaments manuals
    "silent": False,            # notificació silenciosa
    "min_severity": "Informativa",  # gravetat mínima per enviar automàticament
    "commands_enabled": False,  # mode d'ordres del bot (/estat, /resum...)
    "auditor": "",
}


def config_path():
    return os.path.join(os.path.dirname(portal_settings_path()), "telegram.json")


def _read_file():
    try:
        with open(config_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_file(data):
    path = config_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def keyring_available():
    if keyring is None:
        return False
    try:
        backend = keyring.get_keyring()
        return "fail" not in type(backend).__module__ and getattr(backend, "priority", 1) > 0
    except Exception:  # noqa: BLE001
        return False


# ---------------------------------------------------------------------- #
# Opcions
# ---------------------------------------------------------------------- #
def load_settings():
    data = dict(DEFAULTS)
    stored = _read_file()
    data.update({k: v for k, v in stored.items() if k in DEFAULTS})
    env_chat = os.environ.get(CHAT_ENV, "").strip()
    if env_chat:
        data["chat_id"] = env_chat
    return data


def save_settings(settings):
    stored = _read_file()
    stored.update({k: v for k, v in settings.items() if k in DEFAULTS})
    return _write_file(stored)


# ---------------------------------------------------------------------- #
# Token del bot
# ---------------------------------------------------------------------- #
def load_token():
    """Retorna (token, origen): origen és "entorn", "clauer", "fitxer" o ""."""
    token = os.environ.get(TOKEN_ENV, "").strip()
    if token:
        return token, "entorn"
    if keyring_available():
        try:
            token = (keyring.get_password(KEYRING_SERVICE, KEYRING_USER) or "").strip()
            if token:
                return token, "clauer"
        except KeyringError:
            pass
    token = (_read_file().get("bot_token") or "").strip()
    return token, ("fitxer" if token else "")


def save_token(token):
    """Desa el token al clauer del sistema; si no n'hi ha, al fitxer amb permisos 600."""
    token = token.strip()
    if keyring_available():
        try:
            keyring.set_password(KEYRING_SERVICE, KEYRING_USER, token)
            stored = _read_file()
            if stored.pop("bot_token", None) is not None:  # no deixar còpies en clar
                _write_file(stored)
            return "clauer"
        except KeyringError:
            pass
    stored = _read_file()
    stored["bot_token"] = token
    _write_file(stored)
    return "fitxer"


def delete_token():
    if keyring_available():
        try:
            keyring.delete_password(KEYRING_SERVICE, KEYRING_USER)
        except KeyringError:
            pass
    stored = _read_file()
    if stored.pop("bot_token", None) is not None:
        _write_file(stored)


def is_configured():
    from core import argos_api
    token, _ = load_token()
    return bool(token and load_settings().get("chat_id")) if token else argos_api.available()
