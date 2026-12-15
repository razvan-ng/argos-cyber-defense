"""Avís de versió nova de SentinelX, amb actualització automàtica si s'ha instal·lat amb el .deb."""
import os
import re
import threading
import webbrowser

import customtkinter as ctk

from core.updates import LAUNCHER, UpdateCheckError, download_deb, install_deb, installed_from_deb
from gui.theme import APP_VERSION, COLOR_ACCENT, COLOR_ACCENT_HOVER, COLOR_PRIMARY_DARK


def _plain(markdown):
    """Notes de la release (Markdown de CHANGELOG.md) en text llegible."""
    text = re.sub(r"\n[ \t]+(?=\S)", " ", markdown)  # línies partides d'una mateixa entrada
    text = re.sub(r"^#+\s*", "", text, flags=re.M)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    return text.replace("**", "").replace("`", "").replace("*", "").strip()


class UpdateDialog(ctk.CTkToplevel):
    def __init__(self, master, info):
        super().__init__(master)
        self.info = info
        self.title("Versió nova de SentinelX")
        self.geometry("620x480")
        self.minsize(520, 380)
        self.transient(master)
        self.automatic = installed_from_deb() and info.get("deb")

        ctk.CTkLabel(self, text=f"Hi ha disponible SentinelX {info['latest']}",
                     font=("Segoe UI", 16, "bold")).pack(pady=(20, 2))
        ctk.CTkLabel(self, text=f"Teniu la versió {APP_VERSION}.", text_color="#5B6472").pack(pady=(0, 10))

        buttons = ctk.CTkFrame(self, fg_color="transparent")
        buttons.pack(side="bottom", pady=(6, 16))
        self.later_btn = ctk.CTkButton(buttons, text="Més tard", command=self.destroy, fg_color="transparent",
                                       border_width=1, border_color=COLOR_PRIMARY_DARK, text_color=COLOR_PRIMARY_DARK)
        self.later_btn.grid(row=0, column=0, padx=8)
        self.action_btn = ctk.CTkButton(
            buttons, text="Actualitza ara" if self.automatic else "Obre la descàrrega", command=self._action,
            fg_color=COLOR_ACCENT, hover_color=COLOR_ACCENT_HOVER, text_color=COLOR_PRIMARY_DARK)
        self.action_btn.grid(row=0, column=1, padx=8)

        self.status = ctk.CTkLabel(self, text=self._hint(), wraplength=560, justify="left", text_color="#5B6472")
        self.status.pack(side="bottom", padx=20, pady=(4, 2), fill="x")
        self.progress = ctk.CTkProgressBar(self)
        self.progress.set(0)

        notes = ctk.CTkTextbox(self, wrap="word")
        notes.pack(padx=20, pady=4, fill="both", expand=True)
        notes.insert("1.0", _plain(info.get("notes") or "Consulteu els canvis a GitHub."))
        notes.configure(state="disabled")
        self.after(100, self.lift)

    def _hint(self):
        if self.automatic:
            return "SentinelX descarregarà la versió nova i la instal·larà. Us demanarà la contrasenya d'administrador."
        return ("Aquesta còpia no s'ha instal·lat amb el paquet .deb i no es pot actualitzar sola. Descarregueu el "
                ".deb (s'instal·la amb doble clic) i, a partir d'aleshores, SentinelX s'actualitzarà sol.")

    def _action(self):
        if not self.automatic:
            webbrowser.open(self.info["url"])
            self.destroy()
            return
        self.action_btn.configure(state="disabled")
        self.later_btn.configure(state="disabled")
        self.progress.pack(side="bottom", padx=20, pady=(0, 4), fill="x")
        self.status.configure(text="Descarregant la versió nova...", text_color="#5B6472")
        threading.Thread(target=self._update_worker, daemon=True).start()

    def _update_worker(self):
        try:
            path = download_deb(self.info["deb"], on_progress=lambda f: self.after(0, lambda: self.progress.set(f)))
            self.after(0, lambda: self.status.configure(text="Instal·lant... Escriviu la contrasenya d'administrador."))
            install_deb(path)
        except UpdateCheckError as exc:
            self.after(0, lambda msg=str(exc): self._failed(msg))
            return
        self.after(0, self._installed)

    def _failed(self, message):
        self.status.configure(text=message, text_color="#C62828")
        self.action_btn.configure(state="normal", text="Torna-ho a provar")
        self.later_btn.configure(state="normal")

    def _installed(self):
        self.status.configure(text=f"SentinelX {self.info['latest']} s'ha instal·lat. Cal reiniciar l'aplicació.",
                              text_color="#2E7D32")
        self.later_btn.configure(state="normal", text="Reinicia més tard")
        self.action_btn.configure(state="normal", text="Reinicia ara", command=self._restart)

    def _restart(self):
        os.execv(LAUNCHER, [LAUNCHER])
