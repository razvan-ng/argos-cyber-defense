"""Servei de notificacions de Telegram compartit per tota l'aplicació.

Centralitza la lectura de la configuració, l'enviament asíncron (perquè la
interfície no es bloquegi mai) i l'historial d'enviaments. Les pestanyes
d'auditoria només han de cridar notify_*().
"""
import datetime
import os
import tempfile
import threading

from core import telegram_config as cfg
from core import telegram_notifier as tg

SEV_RANK = {s: i for i, s in enumerate(tg.SEVERITY_ORDER)}


class TelegramService:
    def __init__(self, company="Argos Cyber Defense", product="SentinelX"):
        self.company = company
        self.product = product
        self.history = []          # [(datetime, tipus, objectiu, estat)]
        self.listeners = []        # funcions cridades quan canvia l'historial

    # --- configuració ------------------------------------------------- #
    @staticmethod
    def settings():
        return cfg.load_settings()

    @staticmethod
    def token():
        return cfg.load_token()[0]

    def configured(self):
        return cfg.is_configured()

    def _kw(self):
        return {"company": self.company, "product": self.product, "auditor": self.settings().get("auditor", "")}

    # --- historial ---------------------------------------------------- #
    def _record(self, kind, target, status):
        self.history.insert(0, (datetime.datetime.now(), kind, target, status))
        del self.history[200:]
        for fn in list(self.listeners):
            try:
                fn()
            except Exception:  # noqa: BLE001
                pass

    # --- enviament ---------------------------------------------------- #
    def _send_async(self, kind, target, message, on_done=None, document=None, caption=""):
        settings, token = self.settings(), self.token()

        def worker():
            try:
                tg.send_telegram_message(settings["chat_id"], message, token, silent=settings.get("silent"))
                if document:
                    tg.send_telegram_document(settings["chat_id"], document, token, caption=caption,
                                              silent=settings.get("silent"))
                self._record(kind, target, "✔ Enviat")
                if on_done:
                    on_done(True, "Missatge enviat correctament a Telegram.")
            except (tg.TelegramError, OSError) as exc:
                self._record(kind, target, f"✖ {exc}")
                if on_done:
                    on_done(False, str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def build_tool_message(self, result):
        return tg.build_audit_message(result.tool, result.target, result.counts(), result.highlights(),
                                      result.info[:4], **self._kw())

    def build_session_message(self, session, tool="SentinelX (auditoria completa)"):
        return tg.summary_from_session(session, tool=tool, **self._kw())

    # --- auditories de la v2.10 (ssh_audit / enum4linux): llistes de Vulnerability ---
    def build_findings_message(self, tool, target, vulns, info=None):
        counts = {sev: 0 for sev in tg.SEVERITY_ORDER}
        for v in vulns:
            counts[v.severity.value] += 1
        ordered = sorted(vulns, key=lambda v: (SEV_RANK[v.severity.value], -(v.cvss_score or 0)))
        highlights = []
        for v in ordered:
            cve = f"{v.cve_id} " if v.cve_id and v.cve_id != "N/A" else ""
            highlights.append(f"[{v.severity.value}] {cve}{v.description}"[:300])
        return tg.build_audit_message(tool, target, counts, highlights, info or [], **self._kw())

    def send_findings(self, tool, target, vulns, info=None, on_done=None):
        self._send_async(tool, target, self.build_findings_message(tool, target, vulns, info), on_done)

    def notify_findings(self, tool, target, vulns, info=None, on_done=None):
        counts = {sev: 0 for sev in tg.SEVERITY_ORDER}
        for v in vulns:
            counts[v.severity.value] += 1
        if self._should_auto_send(counts):
            self.send_findings(tool, target, vulns, info, on_done)
            return True
        return False

    def send_tool_result(self, result, on_done=None):
        self._send_async(result.tool, result.target, self.build_tool_message(result), on_done)

    def send_session(self, session, on_done=None, pdf_generator=None, tool="SentinelX (auditoria completa)"):
        document = None
        if pdf_generator and self.settings().get("attach_pdf"):
            document = self.make_pdf(pdf_generator)
        self._send_async(tool, session.target, self.build_session_message(session, tool), on_done,
                         document=document, caption="📄 Informe complet d'auditoria | SentinelX")

    def send_text(self, kind, target, message, on_done=None):
        self._send_async(kind, target, message, on_done)

    @staticmethod
    def make_pdf(pdf_generator):
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(tempfile.gettempdir(), f"SentinelX_informe_{stamp}.pdf")
        pdf_generator.generate_pdf(path)
        return path

    # --- enviament automàtic ------------------------------------------ #
    def _should_auto_send(self, counts):
        settings = self.settings()
        if not (settings.get("auto_send") and self.configured()):
            return False
        threshold = SEV_RANK.get(settings.get("min_severity", "Informativa"), 4)
        if threshold >= 4:
            return True  # s'envia sempre, també els «Tot OK»
        return any(counts.get(s) for s in tg.SEVERITY_ORDER if SEV_RANK[s] <= threshold)

    def notify_tool_result(self, result, on_done=None):
        if self._should_auto_send(result.counts()):
            self.send_tool_result(result, on_done)
            return True
        return False

    def notify_session(self, session, tool, on_done=None):
        counts = {s: 0 for s in tg.SEVERITY_ORDER}
        for h in session.hosts:
            for svc in h.services:
                for v in svc.vulnerabilities:
                    counts[v.severity.value] += 1
        for v in session.hardening_findings:
            counts[v.severity.value] += 1
        if self._should_auto_send(counts):
            self._send_async(tool, session.target, self.build_session_message(session, tool), on_done)
            return True
        return False
