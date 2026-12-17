"""Pestanya Enumeració SMB: equips Windows i Samba amb enum4linux.

Fa servir el mòdul core/enum4linux.py, el mateix que l'script enumeracio_smb.py. L'usuari indica
una IP, un nom d'equip o un rang de xarxa (en aquest cas, primer es busquen amb nmap els equips
amb el port 139 o 445 obert) i tria què vol enumerar. La sortida d'enum4linux es veu en directe i,
en acabar, els resultats es mostren en forma d'arbre, amb la informació sensible o explotable
ressaltada en vermell (explotable) o en taronja (sensible). Cada enumeració es desa a la sessió
d'auditoria i les troballes passen al servei SMB de l'equip (Tauler i Expedients).
"""
import threading
from tkinter import messagebox, ttk

import customtkinter as ctk

from core import cancel as stoppable
from core.enum4linux import (
    ALT, DEFAULT_RID_RANGE, MITJA, OPTIONS, RISK_LABELS, Enum4linuxError, build_command,
    display_command, find_command, install, install_hint, is_available, is_range, polenum_available, run_range,
    validate_rid_range, validate_target, validate_username,
)
from core.telegram_reports import smb_payload
from gui.theme import (
    COLOR_ACCENT, COLOR_ACCENT_HOVER, COLOR_BORDER, COLOR_CONSOLE, COLOR_CONSOLE_TEXT, COLOR_DANGER,
    COLOR_PRIMARY_DARK, COLOR_SUCCESS, COLOR_TEXT_MUTED, FONT_DISPLAY_FAMILY, FONT_MONO_FAMILY,
)
from gui.widgets.table import Table
from gui.widgets.row_detail import row_detail

RISK_COLORS = {ALT: COLOR_DANGER, MITJA: "#B7791F"}
SESSION_LABELS = {True: "Permesa", False: "No permesa", None: "Desconeguda"}


class SmbTab(ctk.CTkFrame):
    def __init__(self, master, app_state, on_hosts_changed=None, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.app_state = app_state
        self.on_hosts_changed = on_hosts_changed
        self._running = False
        self._build_ui()
        self._update_install_state()
        self._update_command()

    # ------------------------------------------------------------------ #
    # Interfície
    # ------------------------------------------------------------------ #
    def _build_ui(self):
        outline = {"fg_color": "transparent", "border_width": 1, "border_color": COLOR_PRIMARY_DARK,
                   "text_color": COLOR_PRIMARY_DARK}
        accent = {"fg_color": COLOR_ACCENT, "hover_color": COLOR_ACCENT_HOVER, "text_color": COLOR_PRIMARY_DARK}

        card = ctk.CTkFrame(self, border_width=1, border_color=COLOR_BORDER)
        card.pack(fill="x", padx=12, pady=(8, 6))
        card.grid_columnconfigure(5, weight=1)
        head = ctk.CTkFrame(card, fg_color="transparent")
        head.grid(row=0, column=0, columnspan=6, sticky="ew", padx=16, pady=(10, 2))
        ctk.CTkLabel(head, text="Enumeració SMB", font=(FONT_DISPLAY_FAMILY, 15, "bold"),
                     text_color=COLOR_PRIMARY_DARK).pack(side="left")
        self.tool_label = ctk.CTkLabel(card, text="", anchor="w", justify="left", wraplength=1050)
        self.tool_label.grid(row=1, column=0, columnspan=6, sticky="w", padx=16, pady=(0, 6))

        ctk.CTkLabel(card, text="Objectiu (IP o rang):").grid(row=2, column=0, sticky="w", padx=(16, 8), pady=4)
        self.target_entry = ctk.CTkEntry(card, width=200, placeholder_text="ex. 192.168.1.10 o 192.168.1.0/24")
        self.target_entry.grid(row=2, column=1, sticky="w", pady=4)
        ctk.CTkLabel(card, text="Usuari:").grid(row=2, column=2, sticky="w", padx=(16, 8), pady=4)
        self.user_entry = ctk.CTkEntry(card, width=140, placeholder_text="buit: sessió nul·la")
        self.user_entry.grid(row=2, column=3, sticky="w", pady=4)
        ctk.CTkLabel(card, text="Contrasenya:").grid(row=2, column=4, sticky="w", padx=(16, 8), pady=4)
        self.password_entry = ctk.CTkEntry(card, width=140, show="•")
        self.password_entry.grid(row=2, column=5, sticky="w", pady=4)
        for entry in (self.target_entry, self.user_entry, self.password_entry):
            entry.bind("<KeyRelease>", lambda _e: self._update_command())
            entry.bind("<Return>", lambda _e: self._run())

        options = ctk.CTkFrame(card, fg_color="transparent")
        options.grid(row=3, column=0, columnspan=6, sticky="w", padx=12, pady=4)
        self.option_vars = {}
        for index, (key, flag, name, default) in enumerate(OPTIONS):
            var = ctk.BooleanVar(value=default)
            self.option_vars[key] = var
            ctk.CTkCheckBox(options, text=f"{name} ({flag})", variable=var, command=self._update_command).grid(
                row=index // 5, column=index % 5, sticky="w", padx=4, pady=3)

        ctk.CTkLabel(card, text="Rang de RID:").grid(row=4, column=0, sticky="w", padx=(16, 8), pady=4)
        self.rid_entry = ctk.CTkEntry(card, width=200)
        self.rid_entry.insert(0, DEFAULT_RID_RANGE)
        self.rid_entry.grid(row=4, column=1, sticky="w", pady=4)
        self.rid_entry.bind("<KeyRelease>", lambda _e: self._update_command())
        ctk.CTkLabel(card, text="Comanda:").grid(row=4, column=2, sticky="w", padx=(16, 8), pady=4)
        self.command_entry = ctk.CTkEntry(card, font=(FONT_MONO_FAMILY, 12))
        self.command_entry.grid(row=4, column=3, columnspan=3, sticky="ew", padx=(0, 16), pady=4)

        bottom = ctk.CTkFrame(card, fg_color="transparent")
        bottom.grid(row=5, column=0, columnspan=6, sticky="ew", padx=16, pady=(4, 12))
        ctk.CTkLabel(bottom, text="Enumeració desada:").pack(side="left")
        self.saved_var = ctk.StringVar(value="")
        self.saved_menu = ctk.CTkOptionMenu(bottom, values=[""], variable=self.saved_var, width=200,
                                            command=lambda _v: self._show_selected())
        self.saved_menu.pack(side="left", padx=8)
        self.tg_btn = ctk.CTkButton(bottom, text="Envia a Telegram", width=150,
                                    command=self._send_telegram, fg_color=COLOR_PRIMARY_DARK)
        self.tg_btn.pack(side="left", padx=8)
        self.run_btn = ctk.CTkButton(bottom, text="Enumera", width=130, command=self._run, **accent)
        self.run_btn.pack(side="right")
        self.install_btn = ctk.CTkButton(bottom, text="Instal·la enum4linux", width=160, command=self._install,
                                         **outline)

        self.progress = ctk.CTkProgressBar(self, mode="determinate", height=6)
        self.progress.pack(fill="x", padx=12, pady=(0, 6))
        self.progress.set(0)
        self.status_label = ctk.CTkLabel(self, text="Preparat.", anchor="w", justify="left", wraplength=1100)
        self.status_label.pack(side="bottom", fill="x", padx=12, pady=(2, 6))

        self.views = ctk.CTkTabview(self, height=320)
        self.views.pack(fill="both", expand=True, padx=12)
        results = self.views.add("Resultats")
        raw = self.views.add("Sortida d'enum4linux")

        tree_frame = ctk.CTkFrame(results, fg_color="transparent")
        tree_frame.pack(fill="both", expand=True)
        self.tree = Table(tree_frame, columns=("risc", "detall"), show="tree headings")
        row_detail(tree_frame, self.tree).pack(side="bottom", fill="x", padx=8, pady=(4, 0))
        self.tree.heading("#0", text="Element")
        self.tree.heading("risc", text="Risc")
        self.tree.heading("detall", text="Detall")
        self.tree.column("#0", width=470, stretch=False)
        self.tree.column("risc", width=95, stretch=False)
        self.tree.column("detall", width=600, stretch=True)
        for risk, color in RISK_COLORS.items():
            self.tree.tag_configure(risk, foreground=color)
        self.tree.tag_configure("seccio", font=("Segoe UI", 11, "bold"))
        self.tree.tag_configure("alerta", font=("Segoe UI", 11, "bold"), foreground=COLOR_DANGER)
        self.tree.tag_configure("nota", foreground=COLOR_TEXT_MUTED)
        scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)

        self.output = ctk.CTkTextbox(raw, wrap="none", font=(FONT_MONO_FAMILY, 11), fg_color=COLOR_CONSOLE,
                                     text_color=COLOR_CONSOLE_TEXT)
        self.output.pack(fill="both", expand=True)
        self.output.configure(state="disabled")

    def _set_status(self, text, color=None):
        self.status_label.configure(text=text, text_color=color or COLOR_PRIMARY_DARK)

    def _selected_options(self):
        return [key for key, var in self.option_vars.items() if var.get()]

    def _update_command(self):
        target = self.target_entry.get().strip() or "<objectiu>"
        if is_range(target):
            target = "<cada equip amb SMB del rang>"
        rid_range = self.rid_entry.get().strip() or DEFAULT_RID_RANGE
        password = self.password_entry.get()
        command = build_command(target, self._selected_options(), self.user_entry.get().strip(), password,
                                rid_range, executable=find_command() or ["enum4linux"])
        self.command_entry.configure(state="normal")
        self.command_entry.delete(0, "end")
        self.command_entry.insert(0, display_command(command, password))
        self.command_entry.configure(state="readonly")

    def _update_install_state(self):
        command = find_command()
        if is_available():
            self.install_btn.pack_forget()
            # Només es mostra si falta alguna cosa
            self.tool_label.configure(text="" if polenum_available() else
                                      "polenum no hi és: la política de contrasenyes serà parcial.",
                                      text_color=COLOR_TEXT_MUTED)
        else:
            if command is None:
                self.install_btn.pack(side="right", padx=(0, 8))
            self.tool_label.configure(text=install_hint(), text_color=COLOR_DANGER)
        self.tool_label.grid() if self.tool_label.cget("text") else self.tool_label.grid_remove()
        self.run_btn.configure(state="normal" if is_available() and not self._running else "disabled")

    def _set_running(self, running, message=""):
        self._running = running
        self.install_btn.configure(state="disabled" if running else "normal")
        if running:
            self.run_btn.configure(state="disabled")
            self.progress.configure(mode="indeterminate")
            self.progress.start()
            self._set_status(message)
        else:
            self.progress.stop()
            self.progress.configure(mode="determinate")
            self.progress.set(0)
            self._update_install_state()

    def _install(self):
        self._set_running(True, "Descarregant enum4linux i polenum a tools/ (pot trigar uns minuts)...")

        def worker():
            try:
                message, color = install(), COLOR_SUCCESS
            except Enum4linuxError as exc:
                message, color = str(exc), COLOR_DANGER
            if not is_available():
                color = COLOR_DANGER
            self.after(0, lambda: (self._set_running(False), self._update_command(), self._set_status(message, color)))

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------ #
    # Execució
    # ------------------------------------------------------------------ #
    def _run(self):
        if self._running:
            return
        try:
            target = validate_target(self.target_entry.get())
            username = validate_username(self.user_entry.get())
            rid_range = validate_rid_range(self.rid_entry.get())
        except Enum4linuxError as exc:
            self._set_status(str(exc), COLOR_DANGER)
            return
        options = self._selected_options()
        if not options:
            self._set_status("Trieu almenys una opció d'enumeració.", COLOR_DANGER)
            return
        password = self.password_entry.get()
        scope = f"els equips amb SMB del rang {target}" if is_range(target) else target
        if self.app_state.safe_mode and not messagebox.askyesno(
            "Confirmació requerida (Mode Segur)",
            f"enum4linux farà moltes consultes SMB i RPC a {scope} per obtenir-ne usuaris, grups i recursos "
            "compartits. Fes-ho només si tens autorització per auditar-los. Vols continuar?",
        ):
            return
        self._clear_output()
        self.views.set("Sortida d'enum4linux")
        first = "Buscant amb nmap els equips amb el port 139 o 445 obert..." if is_range(target) else \
            f"Enumerant {target} amb enum4linux..."
        self._set_running(True, first)

        def on_line(line):
            self.after(0, lambda: self._append_output(line))

        def on_host(index, total, host):
            self.after(0, lambda: self._set_status(f"Enumerant {host} ({index} de {total}) amb enum4linux..."))
            on_line(f"\n######## {host} ({index}/{total}) ########")

        stop = stoppable.begin("Enumeració SMB")

        def worker():
            try:
                hosts, results = run_range(target, options, username, password, rid_range, on_line, on_host, stop)
            except stoppable.Cancelled:
                self.after(0, lambda: self._run_failed("Enumeració aturada."))
                return
            except Enum4linuxError as exc:
                message = str(exc)
                self.after(0, lambda: self._run_failed(message))
                return
            except Exception as exc:  # noqa: BLE001 - un error inesperat no ha de bloquejar la pestanya
                message = f"Error inesperat en enumerar: {exc}"
                self.after(0, lambda: self._run_failed(message))
                return
            finally:
                stoppable.end(stop)
            self.after(0, lambda: self._run_done(target, hosts, results))

        threading.Thread(target=worker, daemon=True).start()

    def _run_failed(self, message):
        self._set_running(False)
        self._set_status(message, COLOR_DANGER)

    def _run_done(self, target, hosts, results):
        self._set_running(False)
        if not hosts:
            self._set_status(f"No s'ha trobat cap equip amb el port 139 o 445 obert a {target}.", COLOR_DANGER)
            return
        if not results:
            self._set_status("enum4linux no ha pogut enumerar cap equip. Vegeu la sortida.", COLOR_DANGER)
            return
        if not self.app_state.session.target:
            self.app_state.session.target = target
        for result in results:
            self.app_state.add_smb_enum(result)
        self._refresh_saved(results[0]["objectiu"])
        self.views.set("Resultats")
        if self.on_hosts_changed:
            self.on_hosts_changed()
        explotables = sum(r["resum"]["explotables"] for r in results)
        sensibles = sum(r["resum"]["sensibles"] for r in results)
        self._set_status(f"Enumeració acabada: {len(results)} equip(s), {explotables} element(s) explotable(s) i "
                         f"{sensibles} de sensible(s). S'han afegit a l'auditoria (Tauler i Expedients).",
                         COLOR_DANGER if explotables else COLOR_SUCCESS)
        for result in results:
            if self.app_state.telegram.notify_findings(*smb_payload(result), on_done=self._telegram_done):
                self._set_status(self.status_label.cget("text") + " | Enviant el resum a Telegram...")

    # ------------------------------------------------------------------ #
    # Telegram
    # ------------------------------------------------------------------ #
    def _send_telegram(self):
        result = next((r for r in self.app_state.session.smb_enums if r["objectiu"] == self.saved_var.get()), None)
        if result is None:
            messagebox.showinfo("Telegram", "Primer cal fer (o seleccionar) una enumeració SMB.")
            return
        if not self.app_state.telegram.configured():
            messagebox.showwarning("Telegram", "Configura primer el bot a la pestanya Telegram.")
            return
        self.tg_btn.configure(state="disabled")
        self.app_state.telegram.send_findings(*smb_payload(result), on_done=self._telegram_done)

    def _telegram_done(self, ok, message):
        self.after(0, lambda: (self.tg_btn.configure(state="normal"),
                               self._set_status(("✔ Telegram: " if ok else "✖ Telegram: ") + message,
                                                COLOR_SUCCESS if ok else COLOR_DANGER)))

    def _clear_output(self):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")

    def _append_output(self, line):
        self.output.configure(state="normal")
        self.output.insert("end", line + "\n")
        self.output.see("end")
        self.output.configure(state="disabled")

    # ------------------------------------------------------------------ #
    # Resultats desats
    # ------------------------------------------------------------------ #
    def sync_with_session(self):
        """Torna a mostrar les enumeracions de la sessió actual (p. ex. després d'obrir un expedient)."""
        results = self.app_state.session.smb_enums
        current = self.saved_var.get()
        if current not in [r["objectiu"] for r in results]:
            current = results[-1]["objectiu"] if results else ""
        self._refresh_saved(current)

    def _refresh_saved(self, selected):
        names = [r["objectiu"] for r in self.app_state.session.smb_enums]
        self.saved_menu.configure(values=names or [""])
        self.saved_var.set(selected)
        self._show_selected()

    def _show_selected(self):
        result = next((r for r in self.app_state.session.smb_enums if r["objectiu"] == self.saved_var.get()), None)
        self.tree.delete(*self.tree.get_children())
        if result is None:
            return
        self._fill_tree(result)
        if not self._running:
            self._clear_output()
            self._append_output(result.get("sortida", ""))

    def _section(self, title, detail="", open_=True, tag="seccio"):
        return self.tree.insert("", "end", text=title, values=("", detail), open=open_, tags=(tag,))

    def _row(self, parent, name, risk="", detail="", tag=None):
        tags = (tag,) if tag else ((risk,) if risk in RISK_COLORS else ())
        return self.tree.insert(parent, "end", text=name, values=(RISK_LABELS.get(risk, risk), detail), tags=tags)

    def _fill_tree(self, result):
        findings = result["troballes"]
        node = self._section(f"Informació sensible o explotable ({len(findings)})",
                             "Res a destacar." if not findings else "", tag="alerta" if findings else "seccio")
        for item in findings:
            self._row(node, item["titol"], item["risc"], item["detall"])

        domain, system, netbios = result["domini"], result["sistema"], result["netbios"]
        node = self._section(f"Equip {result['objectiu']}", f"Enumerat el {result['data'][:16].replace('T', ' ')} "
                             f"en {result.get('durada_s', '?')} s")
        self._row(node, "Grup de treball / domini", "", " | ".join(filter(None, [
            result["grup_treball"] or domain["nom"], domain["tipus"]])) or "Desconegut")
        if domain["sid"]:
            self._row(node, "SID del domini", "", domain["sid"])
        null_risk = ALT if result["sessio_nulla"] and result.get("anonim", True) else ""
        self._row(node, "Sessió nul·la", null_risk, SESSION_LABELS[result["sessio_nulla"]])
        self._row(node, "Sistema operatiu", "", system["descripcio"] or "Desconegut")
        if system["versio"]:
            self._row(node, "Versió del sistema", "", system["versio"])
        if netbios["noms"] or netbios["error"]:
            child = self._row(node, f"Noms NetBIOS ({len(netbios['noms'])})", "",
                              netbios["mac"] and f"MAC {netbios['mac']}" or netbios["error"])
            for name in netbios["noms"]:
                self._row(child, f"{name['nom']} <{name['codi']}>", "",
                          ("Grup | " if name["grup"] else "") + name["descripcio"])
        self._row(node, "Comanda", "", result["comanda"], tag="nota")

        shares = result["recursos"]
        node = self._section(f"Recursos compartits ({len(shares)})")
        for share in shares:
            detail = (f"{share['tipus']} | connexió {share['connexio']}, llistat {share['llistat']}, "
                      f"escriptura {share['escriptura']}") + (f" | {share['motiu']}" if share["motiu"] else "")
            if share["comentari"]:
                detail += f" | {share['comentari']}"
            self._row(node, share["nom"], share["risc"], detail)

        users = result["usuaris"]
        rid = result["rid_cycling"]
        how = f", {rid['usuaris']} per RID cycling" if rid["usuaris"] else ""
        sids = rid.get("sids") or ([rid["sid"]] if rid.get("sid") else [])
        node = self._section(f"Usuaris ({len(users)})", f"{len(sids)} SID consultat(s){how}" if sids else "")
        for user in users:
            child = self._row(node, f"{user['nom']} (RID {user['rid']})", user["risc"],
                              " | ".join(filter(None, [user["nom_complet"], user["descripcio"], user["motiu"]])))
            for label, value in (("Atributs", ", ".join(user["atributs"])), ("SID", user.get("sid", "")),
                                 ("Obtingut amb", user["origen"])):
                if value:
                    self._row(child, label, "", value, tag="nota")

        groups = result["grups"]
        node = self._section(f"Grups ({len(groups)})")
        for group in groups:
            child = self._row(node, f"{group['nom']} (RID {group['rid']})", group["risc"],
                              f"{group['tipus']} | {len(group['membres'])} membre(s)" + (
                                  f" | {group['motiu']}" if group["motiu"] else ""))
            for member in group["membres"]:
                self._row(child, member, "", "", tag="nota")

        weak = dict(result["politica_febleses"])
        node = self._section("Política de contrasenyes", "" if result["politica"] else "Sense dades.")
        for name, value in result["politica"].items():
            self._row(node, name, MITJA if name in weak else "", value + (f" | {weak[name]}" if name in weak else ""))

        if result["impressores"]:
            node = self._section(f"Impressores ({len(result['impressores'])})")
            for printer in result["impressores"]:
                self._row(node, printer["nom"], "", printer["descripcio"])
        if result["errors"]:
            node = self._section(f"Avisos d'enum4linux ({len(result['errors'])})", "", open_=False)
            for error in result["errors"]:
                self._row(node, "", "", error, tag="nota")
