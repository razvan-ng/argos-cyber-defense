"""Mode d'ordres del bot: SentinelX respon ordres enviades des de Telegram.

Un fil en segon pla consulta /getUpdates (long polling) i respon NOMÉS als xats
autoritzats (els IDs configurats). Qualsevol altre xat rep un avís i l'intent queda
registrat al log, perquè ningú aliè pugui consultar els resultats d'una auditoria.
"""
import html
import threading

from core import telegram_notifier as tg

COMMANDS = [
    ("start", "Presentació del bot"),
    ("ajuda", "Llista d'ordres disponibles"),
    ("estat", "Estat de SentinelX i de l'auditoria en curs"),
    ("resum", "Resum de l'informe d'auditoria actual"),
    ("troballes", "Les 10 troballes més greus"),
    ("equips", "Equips i ports detectats"),
    ("informe", "Rep l'informe complet en PDF"),
    ("ping", "Comprova que el bot respon"),
]


class TelegramCommandBot:
    def __init__(self, token, chat_id, session_provider, pdf_provider=None, on_log=lambda _m: None):
        self.token = token
        self.allowed = set(tg.chat_ids(chat_id))  # només els xats autoritzats (els treballadors)
        self.session_provider = session_provider   # funció que retorna la sessió actual
        self.pdf_provider = pdf_provider           # funció que genera i retorna la ruta d'un PDF
        self.on_log = on_log
        self._stop = threading.Event()
        self._thread = None

    @property
    def running(self):
        return bool(self._thread and self._thread.is_alive())

    def start(self):
        if self.running:
            return
        self._stop.clear()
        try:
            tg.set_bot_commands(self.token, COMMANDS)
        except tg.TelegramError as exc:
            self.on_log(f"No s'ha pogut registrar el menú d'ordres: {exc}")
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        self.on_log("Mode d'ordres activat: el bot escolta /estat, /resum, /troballes...")

    def stop(self):
        self._stop.set()
        self.on_log("Mode d'ordres aturat.")

    def _loop(self):
        offset = None
        # Descarta les ordres antigues pendents perquè no s'executin en arrencar
        try:
            pending = tg.get_updates(self.token, timeout=0)
            if pending:
                offset = pending[-1]["update_id"] + 1
        except tg.TelegramError:
            pass
        while not self._stop.is_set():
            try:
                updates = tg.get_updates(self.token, offset=offset, timeout=20)
            except tg.TelegramError as exc:
                self.on_log(f"Error consultant Telegram: {exc}")
                self._stop.wait(5)
                continue
            for upd in updates:
                offset = upd["update_id"] + 1
                msg = upd.get("message") or {}
                text = (msg.get("text") or "").strip()
                chat = msg.get("chat") or {}
                if not text.startswith("/"):
                    continue
                self._handle(str(chat.get("id")), text, msg.get("from", {}))

    def _reply(self, chat_id, text):
        try:
            tg.send_telegram_message(chat_id, text, self.token)
        except tg.TelegramError as exc:
            self.on_log(f"No s'ha pogut respondre: {exc}")

    def _handle(self, chat_id, text, sender):
        command = text.split()[0][1:].split("@")[0].lower()
        who = sender.get("username") or sender.get("first_name") or "?"
        if chat_id not in self.allowed:
            self.on_log(f"⚠ Ordre /{command} rebutjada des d'un xat no autoritzat ({chat_id}, @{who}).")
            self._reply(chat_id, "⛔ Bot privat d'Argos Cyber Defense.")
            return
        self.on_log(f"Ordre rebuda de @{who}: /{command}")
        handler = getattr(self, f"_cmd_{command}", None)
        if handler is None:
            self._reply(chat_id, f"Ordre desconeguda: <code>/{html.escape(command)}</code>. Escriu /ajuda.")
            return
        handler(chat_id)

    # --- ordres -------------------------------------------------------- #
    def _cmd_start(self, chat_id):
        self._reply(chat_id, "🛡️ <b>SentinelX | Argos Cyber Defense</b>\n"
                             "Bot de notificacions d'auditoria. Escriu /ajuda per veure les ordres.")

    def _cmd_ajuda(self, chat_id):
        lines = ["<b>Ordres disponibles</b>"] + [f"/{c} — {d}" for c, d in COMMANDS]
        self._reply(chat_id, "\n".join(lines))

    _cmd_help = _cmd_ajuda

    def _cmd_ping(self, chat_id):
        self._reply(chat_id, "🏓 Pong! SentinelX està en línia.")

    def _cmd_estat(self, chat_id):
        s = self.session_provider()
        vulns = sum(len(svc.vulnerabilities) for h in s.hosts for svc in h.services) + len(s.hardening_findings)
        self._reply(chat_id, "🟢 <b>SentinelX en línia</b>\n"
                             f"🎯 Objectiu: <code>{html.escape(s.target or 'cap')}</code>\n"
                             f"🖥️ Equips: {len(s.hosts)}\n"
                             f"🔌 Ports: {sum(len(h.services) for h in s.hosts)}\n"
                             f"⚠️ Troballes: {vulns}")

    def _cmd_resum(self, chat_id):
        self._reply(chat_id, tg.summary_from_session(self.session_provider()))

    def _cmd_troballes(self, chat_id):
        s = self.session_provider()
        items = []
        for h in s.hosts:
            for svc in h.services:
                for v in svc.vulnerabilities:
                    items.append((v, f"{h.ip}:{svc.port}"))
        items += [(v, "local") for v in s.hardening_findings]
        if not items:
            self._reply(chat_id, "✅ No hi ha troballes a l'auditoria actual.")
            return
        items.sort(key=lambda x: (tg.SEVERITY_ORDER.index(x[0].severity.value), -(x[0].cvss_score or 0)))
        lines = ["<b>🔎 Troballes més greus</b>"]
        for v, where in items[:10]:
            icon = tg.SEVERITY_ICONS.get(v.severity.value, "•")
            code = f"<code>{html.escape(v.cve_id)}</code> " if v.cve_id and v.cve_id != "N/A" else ""
            lines.append(f"{icon} {code}{html.escape(where)} — {html.escape(v.description[:120])}")
        self._reply(chat_id, "\n".join(lines))

    def _cmd_equips(self, chat_id):
        s = self.session_provider()
        if not s.hosts:
            self._reply(chat_id, "Encara no s'ha descobert cap equip.")
            return
        lines = ["<b>🖥️ Equips detectats</b>"]
        for h in s.hosts[:20]:
            ports = ", ".join(f"{x.port}/{x.service_name or '?'}" for x in h.services[:12]) or "sense ports"
            lines.append(f"• <code>{html.escape(h.ip)}</code> {html.escape(h.hostname)} — {html.escape(ports)}")
        self._reply(chat_id, "\n".join(lines))

    def _cmd_informe(self, chat_id):
        if not self.pdf_provider:
            self._reply(chat_id, "La generació de PDF no està disponible.")
            return
        try:
            path = self.pdf_provider()
            tg.send_telegram_document(chat_id, path, self.token, caption="📄 Informe d'auditoria complet | SentinelX")
        except Exception as exc:  # noqa: BLE001
            self._reply(chat_id, f"No s'ha pogut generar l'informe: {html.escape(str(exc))}")
