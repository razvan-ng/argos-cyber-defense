"""Integració de SentinelX amb l'API de bots de Telegram.

Permet enviar a un xat o grup de Telegram els resums dels informes d'auditoria
(escaneig de xarxa, ssh-audit, enum4linux, vulnerabilitats CVE...) de forma
manual (botó de la interfície o línia d'ordres) o automàtica en acabar cada
auditoria.

Totes les peticions es fan amb `requests` contra
https://api.telegram.org/bot<TOKEN>/<mètode>. El token mai es desa al codi:
vegeu core/telegram_config.py per a l'emmagatzematge segur.
"""
import datetime
import html
import time

import requests

API_BASE = "https://api.telegram.org/bot{token}/{method}"
MAX_MESSAGE_LEN = 4096          # límit de Telegram per missatge
REQUEST_TIMEOUT = 15
MAX_RETRIES = 3


class TelegramError(Exception):
    """Error de Telegram amb un missatge apte per mostrar a l'usuari."""


def _redact(text, token):
    """Elimina el token de qualsevol missatge d'error perquè mai surti als logs."""
    return text.replace(token, "<TOKEN>") if token else text


def _call(token, method, data=None, files=None, timeout=REQUEST_TIMEOUT):
    """Crida un mètode de l'API de bots. Reintenta en cas de límit de velocitat (429)."""
    if not token:
        raise TelegramError("No hi ha cap token de bot configurat.")
    url = API_BASE.format(token=token, method=method)
    last_error = ""
    for attempt in range(MAX_RETRIES):
        try:
            resp = requests.post(url, data=data, files=files, timeout=timeout)
        except requests.exceptions.ConnectionError:
            raise TelegramError("No hi ha connexió amb api.telegram.org. Comprova la connexió a Internet.")
        except requests.exceptions.Timeout:
            last_error = "Temps d'espera esgotat connectant amb Telegram."
            continue
        except requests.exceptions.RequestException as exc:
            raise TelegramError(_redact(f"Error de connexió: {exc}", token))

        try:
            body = resp.json()
        except ValueError:
            raise TelegramError(f"Resposta no vàlida de Telegram (HTTP {resp.status_code}).")

        if body.get("ok"):
            return body.get("result")

        code = body.get("error_code", resp.status_code)
        desc = body.get("description", "error desconegut")
        if code == 429:  # Too Many Requests: Telegram indica quant cal esperar
            wait = int(body.get("parameters", {}).get("retry_after", 2))
            time.sleep(min(wait, 30))
            last_error = "Massa peticions seguides a Telegram."
            continue
        raise TelegramError(_explain(code, desc))
    raise TelegramError(last_error or "No s'ha pogut contactar amb Telegram.")


def _via_api(payload, files=None):
    """Sense token local: envia amb el bot de l'empresa a través de l'API d'Argos, que decideix els xats."""
    from core import argos_api
    try:
        return argos_api.post("/v1/telegram", payload, timeout=90, files=files)
    except argos_api.ArgosAPIError as exc:
        raise TelegramError(str(exc)) from exc


def _explain(code, desc):
    """Tradueix els errors habituals de l'API a missatges entenedors."""
    low = desc.lower()
    if code == 401:
        return "Token no vàlid (401 Unauthorized). Revisa el token que t'ha donat @BotFather."
    if code == 404:
        return "Token amb format incorrecte (404). Ha de tenir el format 123456789:ABC..."
    if "chat not found" in low:
        return "Xat no trobat. Envia primer un missatge al bot (o afegeix-lo al grup) i revisa l'ID del xat."
    if "bot was blocked" in low:
        return "L'usuari ha bloquejat el bot. Desbloqueja'l des de Telegram."
    if "not enough rights" in low or "have no rights" in low:
        return "El bot no té permisos per escriure en aquest grup o canal."
    if "can't parse entities" in low:
        return f"Error de format del missatge (HTML): {desc}"
    return f"Telegram ha retornat un error {code}: {desc}"


# ---------------------------------------------------------------------- #
# Funcions genèriques de l'API
# ---------------------------------------------------------------------- #
def chat_ids(value):
    """IDs dels xats autoritzats: «111, 222, 333» → ["111", "222", "333"]."""
    return [part.strip() for part in str(value or "").replace(";", ",").split(",") if part.strip()]


def _to_each(chat_id, send):
    """Envia a cada xat autoritzat; si algun falla, prova igualment la resta i avisa al final."""
    ids = chat_ids(chat_id)
    if not ids:
        raise TelegramError("No hi ha cap ID de xat configurat.")
    results, errors = [], []
    for one in ids:
        try:
            results.append(send(one))
        except TelegramError as exc:
            errors.append(f"{one}: {exc}")
    if errors:
        raise TelegramError(f"No s'ha pogut enviar a {len(errors)} de {len(ids)} xat(s). " + " | ".join(errors))
    return results


def send_telegram_message(chat_id, message, token, parse_mode="HTML", silent=False, disable_preview=True):
    """Envia un missatge de text a cada xat de `chat_id` («111, 222») mitjançant /sendMessage.

    Els missatges de més de 4096 caràcters es divideixen automàticament en
    diversos fragments (respectant els salts de línia). Retorna la llista
    d'identificadors dels missatges enviats.
    """
    if not token:
        return [_via_api({"accio": "missatge", "text": chunk, "silent": bool(silent)}) for chunk in split_message(message)]
    return _to_each(chat_id, lambda one: _send_one(one, message, token, parse_mode, silent, disable_preview))


def _send_one(chat_id, message, token, parse_mode, silent, disable_preview):
    sent = []
    for chunk in split_message(message):
        data = {
            "chat_id": chat_id,
            "text": chunk,
            "disable_web_page_preview": "true" if disable_preview else "false",
            "disable_notification": "true" if silent else "false",
        }
        if parse_mode:
            data["parse_mode"] = parse_mode
        result = _call(token, "sendMessage", data=data)
        sent.append(result.get("message_id"))
    return sent


def send_telegram_document(chat_id, file_path, token, caption="", silent=False):
    """Envia un fitxer (p. ex. l'informe PDF complet) a cada xat autoritzat mitjançant /sendDocument."""
    if not token:
        with open(file_path, "rb") as fh:
            return _via_api({"caption": caption[:1024], "silent": "true" if silent else "false"},
                            files={"document": fh})
    def send(one):
        with open(file_path, "rb") as fh:
            data = {"chat_id": one, "caption": caption[:1024], "parse_mode": "HTML",
                    "disable_notification": "true" if silent else "false"}
            return _call(token, "sendDocument", data=data, files={"document": fh}, timeout=60)
    return _to_each(chat_id, send)


def get_bot_info(token):
    """Valida el token amb /getMe i retorna les dades del bot (nom, @usuari, id)."""
    if not token:
        return _via_api({"accio": "bot"})
    return _call(token, "getMe")


def detect_chats(token):
    """Llegeix /getUpdates i retorna els xats que han escrit al bot recentment.

    Serveix per obtenir l'ID del xat sense eines externes: n'hi ha prou
    d'enviar /start al bot (o escriure al grup on s'ha afegit).
    """
    updates = _call(token, "getUpdates", data={"timeout": 0, "allowed_updates": '["message","channel_post","my_chat_member"]'})
    chats = {}
    for upd in updates or []:
        msg = upd.get("message") or upd.get("channel_post") or upd.get("my_chat_member") or {}
        chat = msg.get("chat")
        if not chat:
            continue
        name = chat.get("title") or " ".join(x for x in (chat.get("first_name"), chat.get("last_name")) if x)
        if chat.get("username"):
            name = f"{name} (@{chat['username']})".strip()
        chats[chat["id"]] = {"id": chat["id"], "type": chat.get("type", ""), "name": name or str(chat["id"])}
    return list(chats.values())


def get_updates(token, offset=None, timeout=25):
    """Consulta llarga (long polling) per al mode d'ordres del bot."""
    data = {"timeout": timeout, "allowed_updates": '["message"]'}
    if offset is not None:
        data["offset"] = offset
    return _call(token, "getUpdates", data=data, timeout=timeout + 10) or []


def set_bot_commands(token, commands):
    """Registra el menú d'ordres del bot (botó «/» del xat)."""
    payload = "[" + ",".join(
        '{"command":"%s","description":"%s"}' % (c, d.replace('"', "'")) for c, d in commands
    ) + "]"
    return _call(token, "setMyCommands", data={"commands": payload})


def split_message(text, limit=MAX_MESSAGE_LEN):
    """Divideix un text llarg en fragments de com a molt `limit` caràcters."""
    if len(text) <= limit:
        return [text]
    chunks, current = [], ""
    for line in text.split("\n"):
        while len(line) > limit:  # línia sola més llarga que el límit
            if current:
                chunks.append(current)
                current = ""
            chunks.append(line[:limit])
            line = line[limit:]
        candidate = f"{current}\n{line}" if current else line
        if len(candidate) > limit:
            chunks.append(current)
            current = line
        else:
            current = candidate
    if current:
        chunks.append(current)
    return chunks


def mask_token(token):
    if not token:
        return ""
    if ":" in token:
        bot_id, secret = token.split(":", 1)
        return f"{bot_id}:{'•' * 10}{secret[-4:]}"
    return f"{'•' * 10}{token[-4:]}"


# ---------------------------------------------------------------------- #
# Plantilla estandarditzada del missatge d'auditoria
# ---------------------------------------------------------------------- #
SEVERITY_ICONS = {
    "Crítica": "🟣", "Alta": "🔴", "Mitjana": "🟠", "Baixa": "🔵", "Informativa": "⚪",
}
SEVERITY_ORDER = ["Crítica", "Alta", "Mitjana", "Baixa", "Informativa"]


def _risk_level(counts):
    if counts.get("Crítica"):
        return "🚨 RISC CRÍTIC"
    if counts.get("Alta"):
        return "⚠️ RISC ALT"
    if counts.get("Mitjana"):
        return "🟠 RISC MODERAT"
    if counts.get("Baixa") or counts.get("Informativa"):
        return "🟢 RISC BAIX"
    return "✅ TOT OK"


def build_audit_message(tool, target, counts, highlights=None, extra_lines=None,
                        when=None, company="Argos Cyber Defense", product="SentinelX", auditor=""):
    """Construeix el missatge HTML estandarditzat d'un resultat d'auditoria.

    tool:       nom de l'eina (ssh-audit, enum4linux, nmap, Anàlisi CVE...)
    target:     IP o objectiu auditat
    counts:     {"Crítica": n, "Alta": n, ...}
    highlights: llista de les troballes clau (text pla, s'escapa automàticament)
    extra_lines: línies d'informació addicionals (equips, ports...)
    """
    e = html.escape
    when = when or datetime.datetime.now()
    total = sum(counts.get(s, 0) for s in SEVERITY_ORDER)
    serious = counts.get("Crítica", 0) + counts.get("Alta", 0)

    lines = [
        f"🛡️ <b>{e(product)} | Informe d'auditoria</b>",
        f"<i>{e(company)}</i>",
        "━━━━━━━━━━━━━━━━━━━━",
        f"📅 <b>Data:</b> {when.strftime('%d/%m/%Y %H:%M:%S')}",
        f"🧰 <b>Eina:</b> <code>{e(tool)}</code>",
        f"🎯 <b>Objectiu:</b> <code>{e(target or 'no indicat')}</code>",
    ]
    if auditor:
        lines.append(f"👤 <b>Auditor:</b> {e(auditor)}")
    for extra in extra_lines or []:
        lines.append(e(extra))
    lines += ["", f"<b>Estat:</b> {_risk_level(counts)}"]

    if total:
        lines.append(f"<b>Troballes:</b> {total} | <b>greus (crítiques + altes):</b> {serious}")
        for sev in SEVERITY_ORDER:
            if counts.get(sev):
                lines.append(f"  {SEVERITY_ICONS[sev]} {sev}: <b>{counts[sev]}</b>")
    else:
        lines.append("No s'ha detectat cap vulnerabilitat. <b>Tot OK</b> ✅")

    if highlights:
        lines += ["", "<b>🔎 Troballes clau:</b>"]
        for item in highlights[:8]:
            lines.append(f"• {e(item)}")
        if len(highlights) > 8:
            lines.append(f"<i>… i {len(highlights) - 8} més a l'informe complet.</i>")

    lines += ["━━━━━━━━━━━━━━━━━━━━", f"<i>Missatge automàtic de {e(product)}. Informació confidencial.</i>"]
    return "\n".join(lines)


def summary_from_session(session, tool="SentinelX (auditoria completa)", **kwargs):
    """Resum del missatge a partir de la sessió d'auditoria en curs (equips + CVE + sistema local)."""
    counts = {s: 0 for s in SEVERITY_ORDER}
    entries = []
    for host in session.hosts:
        for svc in host.services:
            for v in svc.vulnerabilities:
                counts[v.severity.value] = counts.get(v.severity.value, 0) + 1
                entries.append((v, f"{host.ip}:{svc.port}/{svc.protocol}"))
    for v in session.hardening_findings:
        counts[v.severity.value] = counts.get(v.severity.value, 0) + 1
        entries.append((v, "Sistema local"))

    entries.sort(key=lambda x: (SEVERITY_ORDER.index(x[0].severity.value), -(x[0].cvss_score or 0)))
    highlights = []
    for v, where in entries:
        cvss = f" (CVSS {v.cvss_score})" if v.cvss_score else ""
        exploit = " | exploit públic" if v.exploit_available else ""
        if v.cve_id and v.cve_id != "N/A":
            label = f"{v.cve_id}{cvss}{exploit}"
        else:  # troballes de configuració (ssh-audit, enum4linux): la descripció és el que importa
            label = (v.description or "Troballa")[:160]
        highlights.append(f"[{v.severity.value}] {label} — {where}")

    ports = sum(len(h.services) for h in session.hosts)
    extra = [f"🖥️ Equips: {len(session.hosts)} | 🔌 Ports oberts: {ports}"]
    target = session.target or ", ".join(h.ip for h in session.hosts[:3])
    return build_audit_message(tool, target, counts, highlights, extra, **kwargs)
