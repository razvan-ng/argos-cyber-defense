"""Pestanya de Telegram: configuració del bot, vista prèvia i enviament d'informes."""
import re
import threading
from tkinter import messagebox

import customtkinter as ctk

from core import telegram_config as cfg
from core import telegram_notifier as tg
from core.report_generator import ReportGenerator
from core.telegram_bot import TelegramCommandBot
from gui.theme import (
    APP_NAME, APP_VERSION, COLOR_ACCENT, COLOR_ACCENT_HOVER, COLOR_DANGER, COLOR_PRIMARY_DARK,
    COLOR_SUCCESS, COLOR_TEXT_MUTED, COMPANY_NAME,
)
from gui.widgets.table import Table
from gui.widgets.log_console import LogConsole
from gui.widgets.settings_popup import SettingsPopup, gear_button

TOKEN_RE = re.compile(r"^\d{6,12}:[A-Za-z0-9_-]{30,}$")
SEVERITIES = ["Informativa", "Baixa", "Mitjana", "Alta", "Crítica"]
SOURCE_LABELS = {"clauer": "clauer del sistema (xifrat)", "fitxer": "fitxer privat (permisos 600)",
                 "entorn": "variable d'entorn", "": "sense token: s'envia amb el bot d'Argos als treballadors"}


def _html_to_preview(text):
    """Converteix l'HTML de Telegram a text pla per a la vista prèvia."""
    text = re.sub(r"</?(b|i|code|u|s|pre)>", "", text)
    # Tk 9 (paquet .deb) no dibuixa els emojis en color i s'hi menja la línia sencera: es treuen de la vista prèvia
    text = re.sub(r"[\U00010000-\U0010FFFF]️?\s?", "", text)
    return text.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").replace("&quot;", '"').replace("&#x27;", "'")


class TelegramTab(ctk.CTkFrame):
    def __init__(self, master, app_state, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.app_state = app_state
        self.service = app_state.telegram
        self.bot = None
        self._build_ui()
        self._load()
        self.service.listeners.append(lambda: self.after(0, self._refresh_history))

    # ------------------------------------------------------------------ #
    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1, uniform="c")
        self.grid_columnconfigure(1, weight=1, uniform="c")
        self.grid_rowconfigure(0, weight=1)

        left = ctk.CTkScrollableFrame(self)
        left.grid(row=0, column=0, sticky="nsew", padx=(12, 6), pady=12)
        right = ctk.CTkFrame(self)
        right.grid(row=0, column=1, sticky="nsew", padx=(6, 12), pady=12)

        # --- 1. Configuració (el token i els xats, opcionals, a la finestra de la rodeta) ---
        head = ctk.CTkFrame(left, fg_color="transparent")
        head.pack(fill="x", padx=12, pady=(10, 2))
        ctk.CTkLabel(head, text="Configuració", font=("Segoe UI", 15, "bold"),
                     text_color=COLOR_PRIMARY_DARK).pack(side="left")
        self.popup = SettingsPopup(self, "Bot de Telegram propi (opcional)")
        gear_button(head, self.popup.open).pack(side="right")
        pop = self.popup.body

        ctk.CTkLabel(pop, text="Token del bot (sense token s'envia amb el bot d'Argos per l'API d'Argos):").pack(anchor="w", pady=(6, 2))
        row = ctk.CTkFrame(pop, fg_color="transparent")
        row.pack(fill="x")
        self.token_entry = ctk.CTkEntry(row, width=400, show="•", placeholder_text="123456789:AAH...")
        self.token_entry.pack(side="left", fill="x", expand=True)
        self.show_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(row, text="Mostra", width=70, variable=self.show_var,
                        command=lambda: self.token_entry.configure(show="" if self.show_var.get() else "•")
                        ).pack(side="left", padx=(8, 0))
        self.token_status = ctk.CTkLabel(pop, text="", text_color=COLOR_TEXT_MUTED, anchor="w")
        self.token_status.pack(anchor="w")

        ctk.CTkLabel(pop, text="Xats autoritzats (IDs separats per comes):").pack(anchor="w", pady=(8, 2))
        row2 = ctk.CTkFrame(pop, fg_color="transparent")
        row2.pack(fill="x")
        self.chat_entry = ctk.CTkEntry(row2, placeholder_text="ex. 123456789, 987654321")
        self.chat_entry.pack(side="left", fill="x", expand=True)
        ctk.CTkButton(row2, text="Detecta xats", width=120, command=self._detect_chat).pack(side="left", padx=(8, 0))
        self.chat_hint = ctk.CTkLabel(pop, text="Només aquests xats reben els avisos i poden fer servir el bot.",
                                      text_color=COLOR_TEXT_MUTED, anchor="w", wraplength=470, justify="left")
        self.chat_hint.pack(anchor="w")
        pop_btns = ctk.CTkFrame(pop, fg_color="transparent")
        pop_btns.pack(fill="x", pady=(14, 0))
        ctk.CTkButton(pop_btns, text="Desa", width=100, command=lambda: self._save() and self.popup.close(),
                      fg_color=COLOR_ACCENT, hover_color=COLOR_ACCENT_HOVER, text_color=COLOR_PRIMARY_DARK
                      ).pack(side="left")
        ctk.CTkButton(pop_btns, text="Esborra", width=80, fg_color="#5B6472", hover_color="#3F4652",
                      command=self._delete).pack(side="left", padx=8)

        ctk.CTkLabel(left, text="Nom de l'auditor (opcional):").pack(anchor="w", padx=12, pady=(8, 2))
        self.auditor_entry = ctk.CTkEntry(left, placeholder_text="ex. Lluc Sarra")
        self.auditor_entry.pack(fill="x", padx=12)

        btns = ctk.CTkFrame(left, fg_color="transparent")
        btns.pack(fill="x", padx=12, pady=(12, 4))
        ctk.CTkButton(btns, text="Desa la configuració", command=self._save,
                      fg_color=COLOR_ACCENT, hover_color=COLOR_ACCENT_HOVER, text_color=COLOR_PRIMARY_DARK
                      ).pack(side="left")
        ctk.CTkButton(btns, text="Prova la connexió", command=self._test_connection, width=130).pack(side="left", padx=8)
        self.bot_label = ctk.CTkLabel(left, text="", anchor="w", wraplength=470, justify="left")
        self.bot_label.pack(anchor="w", padx=12, pady=(4, 0))

        # --- 2. Opcions ---
        ctk.CTkLabel(left, text="Opcions d'enviament", font=("Segoe UI", 15, "bold"),
                     text_color=COLOR_PRIMARY_DARK).pack(anchor="w", padx=12, pady=(16, 4))
        self.auto_var = ctk.BooleanVar()
        ctk.CTkSwitch(left, text="Enviament automàtic en acabar cada auditoria", variable=self.auto_var,
                      command=self._save_options).pack(anchor="w", padx=12, pady=3)
        sev_row = ctk.CTkFrame(left, fg_color="transparent")
        sev_row.pack(anchor="w", padx=12, pady=3)
        ctk.CTkLabel(sev_row, text="Enviar automàticament a partir de la gravetat:").pack(side="left")
        self.sev_var = ctk.StringVar(value="Informativa")
        ctk.CTkOptionMenu(sev_row, values=SEVERITIES, variable=self.sev_var, width=130,
                          command=lambda _v: self._save_options()).pack(side="left", padx=8)
        self.pdf_var = ctk.BooleanVar()
        ctk.CTkSwitch(left, text="Adjuntar l'informe PDF complet en els enviaments manuals",
                      variable=self.pdf_var, command=self._save_options).pack(anchor="w", padx=12, pady=3)
        self.silent_var = ctk.BooleanVar()
        ctk.CTkSwitch(left, text="Notificació silenciosa (sense so)", variable=self.silent_var,
                      command=self._save_options).pack(anchor="w", padx=12, pady=3)
        self.cmd_var = ctk.BooleanVar()
        ctk.CTkSwitch(left, text="Mode d'ordres: respondre /estat, /resum, /troballes, /informe...",
                      variable=self.cmd_var, command=self._toggle_commands).pack(anchor="w", padx=12, pady=3)

        # --- 3. Enviament ---
        ctk.CTkLabel(left, text="Enviar a Telegram", font=("Segoe UI", 15, "bold"),
                     text_color=COLOR_PRIMARY_DARK).pack(anchor="w", padx=12, pady=(16, 4))
        send = ctk.CTkFrame(left, fg_color="transparent")
        send.pack(fill="x", padx=12, pady=(0, 12))
        self.send_btn = ctk.CTkButton(send, text="Envia l'informe actual a Telegram", height=38,
                                      command=self._send_report, fg_color=COLOR_PRIMARY_DARK)
        self.send_btn.pack(fill="x")
        row3 = ctk.CTkFrame(send, fg_color="transparent")
        row3.pack(fill="x", pady=(8, 0))
        ctk.CTkButton(row3, text="Envia el PDF", command=self._send_pdf, width=140).pack(side="left")
        ctk.CTkButton(row3, text="Missatge de prova", command=self._send_test, width=140).pack(side="left", padx=8)
        ctk.CTkButton(row3, text="Actualitza la vista prèvia", command=self._refresh_preview, width=170,
                      fg_color="#5B6472", hover_color="#3F4652").pack(side="left")
        self.status = ctk.CTkLabel(left, text="", anchor="w", wraplength=470, justify="left")
        self.status.pack(anchor="w", padx=12, pady=(0, 10))

        # --- Columna dreta: vista prèvia, historial i log ---
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(1, weight=3)
        right.grid_rowconfigure(3, weight=2)
        right.grid_rowconfigure(5, weight=1)
        ctk.CTkLabel(right, text="Vista prèvia del missatge", font=("Segoe UI", 14, "bold"),
                     text_color=COLOR_PRIMARY_DARK).grid(row=0, column=0, sticky="w", padx=12, pady=(10, 4))
        self.preview = ctk.CTkTextbox(right, wrap="word", font=("Segoe UI", 12), fg_color="#E7F3FB",
                                      border_width=1, border_color="#B7D7EA")
        self.preview.grid(row=1, column=0, sticky="nsew", padx=12)

        ctk.CTkLabel(right, text="Historial d'enviaments", font=("Segoe UI", 14, "bold"),
                     text_color=COLOR_PRIMARY_DARK).grid(row=2, column=0, sticky="w", padx=12, pady=(10, 4))
        hist = ctk.CTkFrame(right)
        hist.grid(row=3, column=0, sticky="nsew", padx=12)
        cols = ("hora", "tipus", "objectiu", "estat")
        self.history = Table(hist, columns=cols, show="headings", height=5)
        for c, title, w in (("hora", "Hora", 70), ("tipus", "Tipus", 150), ("objectiu", "Objectiu", 120),
                            ("estat", "Estat", 200)):
            self.history.heading(c, text=title)
            self.history.column(c, width=w, anchor="w")
        self.history.pack(fill="both", expand=True, padx=2, pady=2)

        ctk.CTkLabel(right, text="Registre del bot", font=("Segoe UI", 14, "bold"),
                     text_color=COLOR_PRIMARY_DARK).grid(row=4, column=0, sticky="w", padx=12, pady=(10, 4))
        self.log = LogConsole(right)
        self.log.grid(row=5, column=0, sticky="nsew", padx=12, pady=(0, 12))

    # ------------------------------------------------------------------ #
    def _load(self):
        settings = cfg.load_settings()
        token, source = cfg.load_token()
        if token:
            self.token_entry.insert(0, token)
        self.token_status.configure(text=f"Emmagatzematge: {SOURCE_LABELS[source]}"
                                         + ("" if cfg.keyring_available() else " | clauer no disponible"))
        self.chat_entry.insert(0, settings["chat_id"])
        self.auditor_entry.insert(0, settings.get("auditor", ""))
        self.auto_var.set(settings["auto_send"])
        self.pdf_var.set(settings["attach_pdf"])
        self.silent_var.set(settings["silent"])
        self.sev_var.set(settings["min_severity"])
        self.cmd_var.set(False)
        self._refresh_preview()
        if settings.get("commands_enabled") and token and settings["chat_id"]:
            self.cmd_var.set(True)
            self._toggle_commands()

    def _set_status(self, text, ok=True):
        self.status.configure(text=text, text_color=COLOR_SUCCESS if ok else COLOR_DANGER)
        self.log.log(("✔ " if ok else "✖ ") + text)  # també al registre, sempre visible

    def _token(self):
        return self.token_entry.get().strip()

    def _save(self):
        token, chat = self._token(), self.chat_entry.get().strip()
        if token and not TOKEN_RE.match(token):
            messagebox.showwarning("Token", "El token no té el format esperat (123456789:ABC...).", parent=self.popup)
            return
        ids = tg.chat_ids(chat)
        if any(not re.match(r"^-?\d+$|^@\w{4,}$", one) for one in ids):
            messagebox.showwarning("Xats autoritzats", "Cada ID ha de ser numèric (o @nomdelcanal), separat per comes.",
                                   parent=self.popup)
            return
        chat = ", ".join(ids)
        where = cfg.save_token(token) if token else ""
        if not token:
            cfg.delete_token()
        settings = cfg.load_settings()
        settings.update(chat_id=chat, auditor=self.auditor_entry.get().strip())
        cfg.save_settings(settings)
        self._save_options()
        self.token_status.configure(text=f"Emmagatzematge: {SOURCE_LABELS.get(where, 'no configurat')}")
        self.log.log(f"Configuració desada (token a: {SOURCE_LABELS.get(where)}; xat {chat or '—'}).")
        self._set_status("Configuració desada de forma segura.")
        return True

    def _save_options(self):
        settings = cfg.load_settings()
        settings.update(auto_send=self.auto_var.get(), attach_pdf=self.pdf_var.get(), silent=self.silent_var.get(),
                        min_severity=self.sev_var.get(), commands_enabled=self.cmd_var.get())
        cfg.save_settings(settings)

    def _delete(self):
        if not messagebox.askyesno("Esborra", "Vols esborrar el token i l'ID del xat d'aquest equip?", parent=self.popup):
            return
        if self.bot:
            self.bot.stop()
            self.cmd_var.set(False)
        cfg.delete_token()
        settings = cfg.load_settings()
        settings.update(chat_id="", chat_name="", commands_enabled=False)
        cfg.save_settings(settings)
        self.token_entry.delete(0, "end")
        self.chat_entry.delete(0, "end")
        self.bot_label.configure(text="")
        self.log.log("Token i xat esborrats.")
        self._set_status("Configuració esborrada.")

    # --- accions que criden l'API (en fils) ---------------------------- #
    def _bg(self, fn, done):
        def worker():
            try:
                res = fn()
                self.after(0, lambda: done(True, res))
            except tg.TelegramError as exc:
                self.after(0, lambda e=exc: done(False, str(e)))
        threading.Thread(target=worker, daemon=True).start()

    def _test_connection(self):
        token = self._token()
        self.log.log("Validant el token amb getMe...")

        def done(ok, res):
            if ok:
                text = f"✔ Connectat amb el bot «{res.get('first_name')}» (@{res.get('username')}, id {res.get('id')})."
                if "xats" in res:
                    text += f" Avisos a {res['xats']} xat(s) de l'equip" + (
                        f": {', '.join(res['destinataris'])}." if res.get("destinataris") else ".")
                self.bot_label.configure(text=text, text_color=COLOR_SUCCESS)
            else:
                self.bot_label.configure(text=f"✖ {res}", text_color=COLOR_DANGER)
            self.log.log(self.bot_label.cget("text"))
        self._bg(lambda: tg.get_bot_info(token), done)

    def _detect_chat(self):
        token = self._token()
        self.log.log("Cercant xats recents amb getUpdates...")

        def done(ok, res):
            if not ok:
                self.log.log(f"✖ {res}")
                self._set_status(res, False)
                return
            if not res:
                self._set_status("Telegram no té cap missatge nou per al bot. Envia-li «hola» des de Telegram "
                             "i torna a prémer «Detecta el xat».", False)
                return
            current = tg.chat_ids(self.chat_entry.get())
            for c in res:
                self.log.log(f"Xat trobat: {c['name']} | {c['type']} | id {c['id']}")
                if str(c["id"]) not in current and messagebox.askyesno(
                        "Autoritza el xat", f"Voleu que «{c['name']}» (id {c['id']}) rebi els avisos i pugui fer servir el bot?",
                        parent=self.popup):
                    current.append(str(c["id"]))
            self.chat_entry.delete(0, "end")
            self.chat_entry.insert(0, ", ".join(current))
            self._set_status("Xats revisats. Prem «Desa la configuració».")
        if self.bot and self.bot.running:
            self._set_status("Atura el mode d'ordres abans de detectar el xat.", False)
            return
        def job():
            info = tg.get_bot_info(token)
            self.after(0, lambda: self.log.log(f"Token vàlid: bot @{info.get('username')}"))
            return tg.detect_chats(token)
        self._bg(job, done)

    def _check_ready(self):
        if not cfg.is_configured():
            messagebox.showwarning("Telegram", "Desa primer el token del bot i l'ID del xat.")
            return False
        return True

    def _after_send(self, ok, msg):
        self.after(0, lambda: (self._set_status(msg, ok), self.send_btn.configure(state="normal")))

    def _generator(self):
        return ReportGenerator(self.app_state.session, COMPANY_NAME, APP_NAME, APP_VERSION)

    def _send_report(self):
        if not self._check_ready():
            return
        if not self.app_state.has_results() and not messagebox.askyesno(
                "Telegram", "Encara no hi ha resultats d'auditoria. Vols enviar igualment un resum «Tot OK»?"):
            return
        self.send_btn.configure(state="disabled")
        self.log.log("Enviant el resum de l'informe actual...")
        self.service.send_session(self.app_state.session, self._after_send, pdf_generator=self._generator())

    def _send_pdf(self):
        if not self._check_ready():
            return
        self.log.log("Generant l'informe PDF i enviant-lo...")
        settings, token = cfg.load_settings(), cfg.load_token()[0]

        def job():
            path = self.service.make_pdf(self._generator())
            target = self.app_state.session.target or "auditoria"
            return tg.send_telegram_document(settings["chat_id"], path, token,
                                             caption=f"📄 <b>Informe d'auditoria</b> | {target}")

        def done(ok, res):
            self.service._record("Informe PDF", self.app_state.session.target, "✔ Enviat" if ok else f"✖ {res}")
            self._after_send(ok, "Informe PDF enviat." if ok else res)
        self._bg(job, done)

    def _send_test(self):
        if not self._check_ready():
            return
        msg = ("🛡️ <b>SentinelX | Missatge de prova</b>\nLa integració amb Telegram funciona correctament. ✅\n"
               f"<i>{COMPANY_NAME}</i>")
        self.service.send_text("Prova", "—", msg, self._after_send)

    def _toggle_commands(self):
        self._save_options()
        if self.cmd_var.get():
            if not self._check_ready():
                self.cmd_var.set(False)
                return
            settings, token = cfg.load_settings(), cfg.load_token()[0]
            self.bot = TelegramCommandBot(
                token, settings["chat_id"], session_provider=lambda: self.app_state.session,
                pdf_provider=lambda: self.service.make_pdf(self._generator()),
                on_log=lambda m: self.after(0, lambda: self.log.log(m)))
            self.bot.start()
        elif self.bot:
            self.bot.stop()

    # --- refresc ---------------------------------------------------------- #
    def _refresh_preview(self):
        msg = self.service.build_session_message(self.app_state.session)
        self.preview.configure(state="normal")
        self.preview.delete("1.0", "end")
        self.preview.insert("1.0", _html_to_preview(msg))
        self.preview.configure(state="disabled")

    def _refresh_history(self):
        self.history.delete(*self.history.get_children())
        for when, kind, target, status in self.service.history:
            self.history.insert("", "end", values=(when.strftime("%H:%M:%S"), kind, target, status))

    def refresh(self):
        self._refresh_preview()
        self._refresh_history()
