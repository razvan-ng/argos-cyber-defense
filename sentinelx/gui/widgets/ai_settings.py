"""Configuració de l'assistent d'IA (pestanya Quant a): clau pròpia de Gemini i anonimització."""
import threading
from tkinter import messagebox

import customtkinter as ctk

from core.ai_assistant import AIAssistant, AIError, delete_api_key, load_config, mask_key, save_config
from gui.theme import COLOR_BORDER, COLOR_DANGER, COLOR_PRIMARY_DARK, COLOR_SUCCESS, COLOR_TEXT_MUTED


class AISettings(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, border_width=1, border_color=COLOR_BORDER, **kwargs)
        outline = {"fg_color": "transparent", "border_width": 1, "border_color": COLOR_PRIMARY_DARK,
                   "text_color": COLOR_PRIMARY_DARK}
        ctk.CTkLabel(self, text="Assistent d'IA", font=("Segoe UI", 13, "bold"),
                     text_color=COLOR_PRIMARY_DARK).pack(anchor="w", padx=16, pady=(12, 2))

        key_row = ctk.CTkFrame(self, fg_color="transparent")
        key_row.pack(fill="x", padx=16, pady=(6, 2))
        ctk.CTkLabel(key_row, text="Clau de Gemini:").pack(side="left")
        self.key_entry = ctk.CTkEntry(key_row, width=260, show="•", placeholder_text="Opcional: clau pròpia")
        self.key_entry.pack(side="left", padx=8)
        ctk.CTkButton(key_row, text="Desa", width=70, command=self._save_key).pack(side="left")
        self.check_btn = ctk.CTkButton(key_row, text="Comprova", width=90, command=self._check, **outline)
        self.check_btn.pack(side="left", padx=8)
        ctk.CTkButton(key_row, text="Esborra", width=80, command=self._delete_key, **outline).pack(side="left")

        self.anonymize_var = ctk.BooleanVar(value=load_config()["anonymize"])
        ctk.CTkCheckBox(self, text="Amaga les IP i els noms dels equips quan s'envien les dades a la IA",
                        variable=self.anonymize_var, command=lambda: save_config(anonymize=self.anonymize_var.get())
                        ).pack(anchor="w", padx=16, pady=(8, 2))
        self.status = ctk.CTkLabel(self, text="", anchor="w", justify="left", wraplength=640)
        self.status.pack(anchor="w", padx=16, pady=(2, 12))
        self._show_status()

    def _show_status(self, text="", color=None):
        config = load_config()
        if text:
            self.status.configure(text=text, text_color=color or COLOR_TEXT_MUTED)
        elif config["source"] == "argos":
            self.status.configure(text="Sense clau: es fa servir l'API d'Argos.", text_color=COLOR_TEXT_MUTED)
        elif config["api_key"]:
            origin = "variable d'entorn GEMINI_API_KEY" if config["source"] == "entorn" else "perfil de l'usuari, permisos 600"
            self.status.configure(text=f"Clau desada ({mask_key(config['api_key'])}, {origin}). Model: {config['model']}.",
                                  text_color=COLOR_TEXT_MUTED)
        else:
            self.status.configure(text="No hi ha cap clau. Creeu-ne una a https://aistudio.google.com/apikey.",
                                  text_color=COLOR_DANGER)

    def _save_key(self):
        key = self.key_entry.get().strip()
        if not key:
            messagebox.showwarning("Falta la clau", "Enganxeu la clau de l'API de Gemini abans de desar-la.")
            return
        save_config(api_key=key)
        self.key_entry.delete(0, "end")
        self._show_status()
        self._check()

    def _delete_key(self):
        if messagebox.askyesno("Esborra la clau", "Voleu esborrar la clau de Gemini desada en aquest equip?"):
            delete_api_key()
            self._show_status()

    def _check(self):
        self.check_btn.configure(state="disabled")
        self._show_status("Comprovant la IA...")

        def worker():
            try:
                done = (f"La IA funciona: ha respost {AIAssistant().check()}.", COLOR_SUCCESS)
            except AIError as exc:
                done = (str(exc), COLOR_DANGER)
            self.after(0, lambda: (self.check_btn.configure(state="normal"), self._show_status(*done)))

        threading.Thread(target=worker, daemon=True).start()
