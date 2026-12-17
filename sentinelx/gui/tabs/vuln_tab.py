"""Pestanya de Correlació de Vulnerabilitats, CVE i Explotabilitat.

Combina dos mètodes complementaris:
  - Anàlisi PASSIU: correlaciona els serveis/versions ja detectats a la
    pestanya de Xarxa amb el diccionari local de CVEs i, opcionalment, la NVD.
  - Escaneig ACTIU: executa els scripts de vulnerabilitats de nmap (NSE,
    --script vuln) directament contra un objectiu, que confirmen la troballa
    interactuant amb el servei real (molta més fiabilitat, també més lent).
Amb l'assistent d'IA configurat (pestanya Quant a), les descripcions que arriben en anglès o
castellà es tradueixen al català i cada troballa es pot explicar en llenguatge senzill.
"""
import threading
import tkinter as tk
from tkinter import messagebox

import customtkinter as ctk

from core import cancel as stoppable
from core.ai_assistant import AIAssistant, AIError, Anonymizer, is_configured, load_config
from core.network_scanner import NetworkScanner
from core.vuln_correlator import VulnerabilityCorrelator
from gui.theme import (
    COLOR_ACCENT, COLOR_ACCENT_HOVER, COLOR_PRIMARY_DARK, COLOR_SUCCESS, COLOR_TEXT_MUTED, SEVERITY_COLORS,
)
from gui.widgets.table import Table
from gui.widgets.ai_dialogs import ExplanationDialog
from gui.widgets.log_console import LogConsole
from gui.widgets.row_detail import row_detail

FALSE_POSITIVE = "Fals positiu"


class VulnTab(ctk.CTkFrame):
    def __init__(self, master, app_state, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.app_state = app_state
        self.scanner = NetworkScanner()
        self._all_rows = []        # [(valors de la fila, (ip, servei, vulnerabilitat))]
        self._row_refs = {}        # id de la fila de la taula -> (ip, servei, vulnerabilitat)
        self._explanations = {}    # explicacions ja demanades a la IA
        self._translate_enabled = False  # es llegeix de la casella al fil principal (Tk no és segur entre fils)
        self._stop = threading.Event()  # el de l'anàlisi en curs (core.cancel)
        self._build_ui()

    def _build_ui(self):
        top = ctk.CTkFrame(self)
        top.pack(fill="x", padx=12, pady=(12, 6))

        ctk.CTkLabel(top, text="Correlació de Vulnerabilitats i CVE", font=("Segoe UI", 14, "bold")).grid(
            row=0, column=0, columnspan=2, padx=8, pady=(8, 4), sticky="w"
        )
        self.online_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(top, text="Consultar NVD API (en línia)", variable=self.online_var).grid(
            row=0, column=2, padx=8, pady=(8, 4), sticky="w"
        )
        self.run_btn = ctk.CTkButton(top, text="Analitzar Serveis Detectats (Passiu)", command=self._run_analysis)
        self.run_btn.grid(row=0, column=3, padx=8, pady=(8, 4))

        ctk.CTkLabel(top, text="Objectiu per a l'escaneig actiu NSE:").grid(
            row=1, column=0, padx=8, pady=(0, 8), sticky="w"
        )
        self.nse_target_entry = ctk.CTkEntry(top, width=180, placeholder_text="ex. 192.168.1.10")
        self.nse_target_entry.grid(row=1, column=1, padx=8, pady=(0, 8), sticky="w")
        self.nse_sudo_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(top, text="Usar sudo", variable=self.nse_sudo_var).grid(
            row=1, column=2, padx=8, pady=(0, 8), sticky="w"
        )
        self.nse_btn = ctk.CTkButton(
            top, text="Escaneig Actiu NSE (nmap --script vuln)", command=self._run_nse_scan,
            fg_color="#7B0000", hover_color="#5C0000",
        )
        self.nse_btn.grid(row=1, column=3, padx=8, pady=(0, 8))

        filter_frame = ctk.CTkFrame(self, fg_color="transparent")
        filter_frame.pack(fill="x", padx=12, pady=(0, 4))
        ctk.CTkLabel(filter_frame, text="Filtrar resultats:").pack(side="left", padx=(0, 6))
        self.filter_entry = ctk.CTkEntry(filter_frame, width=280, placeholder_text="IP, servei, CVE, gravetat o text...")
        self.filter_entry.pack(side="left")
        self.filter_entry.bind("<KeyRelease>", lambda _e: self._apply_filter())
        ctk.CTkButton(filter_frame, text="Netejar filtre", width=110, command=self._clear_filter).pack(side="left", padx=8)
        self.explain_btn = ctk.CTkButton(
            filter_frame, text="Explica amb IA", width=140, command=self._explain_selected,
            fg_color=COLOR_ACCENT, hover_color=COLOR_ACCENT_HOVER, text_color=COLOR_PRIMARY_DARK,
        )
        self.explain_btn.pack(side="right")
        self.translate_var = ctk.BooleanVar(value=is_configured())
        ctk.CTkCheckBox(filter_frame, text="Tradueix al català amb IA", variable=self.translate_var).pack(
            side="right", padx=12
        )

        self.progress = ctk.CTkProgressBar(self, mode="determinate")
        self.progress.pack(fill="x", padx=12, pady=(0, 6))
        self.progress.set(0)

        # Diu què s'està fent i quan ha acabat (l'anàlisi i la traducció poden trigar)
        self.status_label = ctk.CTkLabel(self, text="Preparat.", anchor="w", justify="left", wraplength=1100)
        self.status_label.pack(side="bottom", fill="x", padx=12, pady=(0, 8))

        # El registre es reserva abans que la taula perquè no quedi aixafat en finestres baixes
        self.log_console = LogConsole(self, height=140)
        self.log_console.textbox.configure(height=110)
        self.log_console.pack(side="bottom", fill="x", padx=12, pady=(6, 6))

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=12, pady=6)

        columns = ("severity", "host", "service", "cve", "exploit", "confidence", "description")
        self.tree = Table(body, columns=columns, show="headings", height=10)
        row_detail(body, self.tree, self._detail_text).pack(side="bottom", fill="x", padx=8, pady=(4, 0))
        headings = {
            "severity": "Gravetat", "host": "Equip", "service": "Servei",
            "cve": "CVE", "exploit": "Exploit", "confidence": "Fiabilitat", "description": "Descripció",
        }
        widths = {"severity": 90, "host": 130, "service": 190, "cve": 140, "exploit": 70, "confidence": 100,
                  "description": 300}
        for col in columns:
            self.tree.heading(col, text=headings[col])
            self.tree.column(col, width=widths[col])
        self.tree.pack(fill="both", expand=True, padx=4, pady=(4, 0))
        self.tree.bind("<Double-1>", lambda _e: self._explain_selected())
        self.tree.bind("<Button-3>", self._row_menu)

        for sev, color in SEVERITY_COLORS.items():
            self.tree.tag_configure(sev, foreground=color)
        self.tree.tag_configure(FALSE_POSITIVE, foreground=COLOR_TEXT_MUTED)


    def _status(self, text, color=None):
        self.status_label.configure(text=text, text_color=color or COLOR_PRIMARY_DARK)

    def _finish(self, summary):
        self._set_running(False)
        self._status(summary, COLOR_SUCCESS)

    def _set_running(self, running, message=""):
        if message:
            self._status(message)
        state = "disabled" if running else "normal"
        self.run_btn.configure(state=state)
        self.nse_btn.configure(state=state)
        if running:
            self.progress.configure(mode="indeterminate")
            self.progress.start()
        else:
            self.progress.stop()
            self.progress.configure(mode="determinate")
            self.progress.set(0)

    # ------------------------------------------------------------------ #
    # Anàlisi passiu (correlació per versió)
    # ------------------------------------------------------------------ #
    def _run_analysis(self):
        hosts = self.app_state.session.hosts
        if not hosts:
            messagebox.showinfo(
                "Sense dades",
                "Primer cal executar un escaneig de xarxa a la pestanya 'Auditoria de Xarxa'.",
            )
            return

        self._set_running(True, "Analitzant els serveis detectats...")
        self.log_console.clear()
        self.log_console.log("Iniciant correlació passiva de vulnerabilitats...")
        self._all_rows.clear()
        self._row_refs.clear()
        for row in self.tree.get_children():
            self.tree.delete(row)

        self._translate_enabled = self.translate_var.get()
        self._stop = stoppable.begin("Anàlisi de vulnerabilitats")
        threading.Thread(target=self._analyze_worker, args=(hosts, self.online_var.get()), daemon=True).start()

    def _analyze_worker(self, hosts, use_online):
        correlator = VulnerabilityCorrelator(use_online=use_online, cancel=self._stop)
        total_findings = 0
        foreign = []  # troballes amb la descripció en anglès o castellà (NVD)
        services = [(host, service) for host in hosts for service in host.services]
        for number, (host, service) in enumerate(services, 1):
            if self._stop.is_set():
                break
            label = f"{host.ip}:{service.port} ({service.product or service.service_name} {service.version})"
            self.after(0, lambda m=f"Analitzant {label}...": self.log_console.log(m))
            self.after(0, lambda m=f"Analitzant {label}: servei {number} de {len(services)}...": self._status(m))
            findings = correlator.correlate_service(
                service, on_log=lambda m: self.after(0, lambda msg=m: self.log_console.log(msg))
            )
            # Es conserven les troballes dels escanejos actius (NSE, vulners) que la correlació no troba
            new_ids = {v.cve_id for v in findings}
            service.vulnerabilities = findings + [v for v in service.vulnerabilities if v.cve_id not in new_ids]
            self.app_state.apply_false_positives()
            findings = [v for v in findings if any(v is x for x in service.vulnerabilities)]
            total_findings += len(findings)
            foreign.extend(v for v in findings if not correlator.is_local_text(v))
            for vuln in findings:
                self.after(0, lambda h=host, s=service, v=vuln: self._insert_finding(h.ip, s, v))

        if self._stop.is_set():
            stoppable.end(self._stop)
            self.after(0, self.sync_with_session)
            self.after(0, lambda: self._finish(f"Anàlisi aturada: {total_findings} troballa(es)."))
            return
        self.after(0, lambda: self.log_console.log(f"Anàlisi finalitzada. {total_findings} troballa(es) detectada(es)."))
        self.after(0, lambda: self.app_state.telegram.notify_session(
            self.app_state.session, "Anàlisi de vulnerabilitats CVE",
            lambda ok, m: self.after(0, lambda: self.log_console.log(("✔ Telegram: " if ok else "✖ Telegram: ") + m))))
        # La taula mostra totes les troballes de la sessió, també les que s'havien trobat abans
        # (si la NVD no respon, l'anàlisi no en troba de noves però les anteriors es conserven)
        self.after(0, self.sync_with_session)
        note = self._translate(foreign)
        stoppable.end(self._stop)
        self.after(0, lambda: self._finish(f"Anàlisi acabada: {total_findings} troballa(es).{note}"))

    def _insert_finding(self, ip, service, vuln):
        service_label = f"{service.port}/{service.protocol} {service.product or service.service_name}"
        self._add_row((ip, service_label, vuln))

    def _detail_text(self, item):
        ref = self._row_refs.get(item)
        if ref is None:
            return ""
        ip, service_label, vuln = ref
        return f"{vuln.cve_id} | {ip} | {service_label}: {vuln.description}"

    def _row_values(self, ref):
        ip, service_label, vuln = ref
        exploit_text = "SÍ ⚠" if vuln.exploit_available else "No"
        confidence = FALSE_POSITIVE if self.app_state.is_false_positive(vuln) else vuln.confidence or "-"
        return (vuln.severity.value, ip, service_label, vuln.cve_id, exploit_text, confidence, vuln.description)

    @staticmethod
    def _row_tag(values):
        return FALSE_POSITIVE if values[5] == FALSE_POSITIVE else values[0]

    def _row_menu(self, event):
        item = self.tree.identify_row(event.y)
        ref = self._row_refs.get(item)
        if ref is None:
            return
        self.tree.selection_set(item)
        vuln = ref[2]
        marked = self.app_state.is_false_positive(vuln)
        menu = tk.Menu(self, tearoff=0)
        menu.add_command(label="Desmarca el fals positiu" if marked else "Marca com a fals positiu",
                         command=lambda: self._toggle_false_positive(vuln, marked))
        menu.tk_popup(event.x_root, event.y_root)

    def _toggle_false_positive(self, vuln, marked):
        if marked:
            self.app_state.unmark_false_positive(vuln)
        else:
            self.app_state.mark_false_positive(vuln)
        self.log_console.log(f"{vuln.cve_id}: {'ja no és' if marked else 'marcat com a'} fals positiu.")
        self.sync_with_session()

    # ------------------------------------------------------------------ #
    # Assistent d'IA: traducció i explicacions
    # ------------------------------------------------------------------ #
    def _translate(self, vulns):
        """Tradueix al català les descripcions en anglès o castellà (s'executa en el fil de treball).

        Retorna el text que s'afegeix al missatge final («» si no hi havia res a traduir).
        """
        if not vulns or not self._translate_enabled:
            return ""
        message = f"Traduint {len(vulns)} descripció(ns) al català amb IA..."
        self.after(0, lambda: (self.log_console.log(f"[IA] {message}"), self._status(message)))
        try:
            translations = AIAssistant().translate([v.description for v in vulns], cancel=self._stop)
        except stoppable.Cancelled:
            return " Traducció aturada."
        except AIError as exc:
            self.after(0, lambda msg=str(exc): self.log_console.log(f"[IA] No s'ha pogut traduir: {msg}"))
            return " No s'han pogut traduir les descripcions (vegeu la consola)."
        except Exception as exc:  # noqa: BLE001 - un error inesperat no ha de deixar la pestanya bloquejada
            self.after(0, lambda msg=str(exc): self.log_console.log(f"[IA] Error inesperat en traduir: {msg}"))
            return " No s'han pogut traduir les descripcions (vegeu la consola)."
        for vuln, text in zip(vulns, translations):
            vuln.description = text
        self.after(0, self._refresh_rows)
        self.after(0, lambda: self.log_console.log("[IA] Descripcions traduïdes al català."))
        return " Descripcions traduïdes al català."

    def _explain_selected(self):
        selection = self.tree.selection()
        ref = self._row_refs.get(selection[0]) if selection else None
        if ref is None:
            messagebox.showinfo("Explica amb IA", "Seleccioneu primer una troballa de la taula.")
            return
        if not is_configured():
            messagebox.showinfo("Assistent d'IA", "Configureu la clau de Gemini a Quant a / Crèdits.")
            return
        ip, service_label, vuln = ref
        key = (ip, service_label, vuln.cve_id, vuln.description[:80])
        if key in self._explanations:
            self._show_explanation(ref, self._explanations[key])
            return
        self.explain_btn.configure(state="disabled", text="Explicant...")
        self.log_console.log(f"[IA] Demanant l'explicació de {vuln.cve_id} ({ip})...")
        self._status(f"La IA està preparant l'explicació de {vuln.cve_id}...")

        def worker():
            try:
                anonymizer = Anonymizer(self.app_state.session, enabled=load_config()["anonymize"])
                result = AIAssistant().explain(vuln, service_label, ip, anonymizer)
            except AIError as exc:
                self.after(0, lambda msg=str(exc): self._explain_failed(msg))
                return
            self._explanations[key] = result
            self.after(0, lambda: self._explain_done(ref, result))

        threading.Thread(target=worker, daemon=True).start()

    def _explain_done(self, ref, result):
        self.explain_btn.configure(state="normal", text="Explica amb IA")
        self._status(f"Explicació de {ref[2].cve_id} preparada.", COLOR_SUCCESS)
        self._show_explanation(ref, result)

    def _explain_failed(self, message):
        self.explain_btn.configure(state="normal", text="Explica amb IA")
        self._status("No s'ha pogut preparar l'explicació.")
        self.log_console.log(f"[IA] {message}")
        messagebox.showerror("Assistent d'IA", message)

    def _show_explanation(self, ref, result):
        ip, service_label, vuln = ref
        cvss = f", CVSS {vuln.cvss_score}" if vuln.cvss_score is not None else ""
        ExplanationDialog(self, f"{vuln.cve_id}: gravetat {vuln.severity.value.lower()}{cvss}",
                          f"Equip {ip}, servei {service_label}", result)

    # ------------------------------------------------------------------ #
    # Escaneig actiu (NSE --script vuln)
    # ------------------------------------------------------------------ #
    def _run_nse_scan(self):
        target = self.nse_target_entry.get().strip() or self.app_state.session.target
        if not target:
            messagebox.showwarning(
                "Falta objectiu",
                "Introdueix una IP/host, o escaneja primer un objectiu a la pestanya 'Auditoria de Xarxa'.",
            )
            return
        if not self.nse_target_entry.get().strip():
            self.nse_target_entry.insert(0, target)

        if self.app_state.safe_mode and not messagebox.askyesno(
            "Confirmació requerida (Mode Segur)",
            f"Vols fer l'escaneig actiu NSE sobre {target}? Pot trigar uns minuts.",
        ):
            return

        self._set_running(True, f"Escaneig actiu NSE en curs a {target} (pot trigar uns minuts)...")
        self.log_console.clear()
        self.log_console.log(
            f"Iniciant escaneig ACTIU de vulnerabilitats (nmap --script vuln) sobre {target}. "
            "Pot trigar diversos minuts segons el nombre de ports oberts..."
        )

        def on_output(line):
            self.after(0, lambda: self.log_console.log(line))

        result = {}

        def on_result(findings):
            result["findings"] = findings

        def on_done(code):
            self.after(0, lambda: self._nse_finished(code, result.get("findings") or []))

        self._stop = stoppable.begin("Escaneig NSE", self.scanner.terminate)
        self.scanner.vuln_scan(target, on_output, on_result, on_done, use_sudo=self.nse_sudo_var.get())

    def _nse_finished(self, code, findings):
        if self._stop.is_set():
            stoppable.end(self._stop)
            self._finish("Escaneig NSE aturat.")
            return
        self.log_console.log(f"Escaneig NSE finalitzat (codi de sortida {code}).")
        nse_vulns = self._handle_nse_findings(findings)
        summary = f"Escaneig NSE acabat: {len(nse_vulns)} vulnerabilitat(s) confirmada(es)."
        self._translate_enabled = self.translate_var.get()

        def worker():  # la traducció es fa fora del fil de la interfície
            note = self._translate(nse_vulns)
            stoppable.end(self._stop)
            self.after(0, lambda: self._finish(summary + note))

        threading.Thread(target=worker, daemon=True).start()

    def _handle_nse_findings(self, findings):
        if not findings:
            self.log_console.log("Els scripts NSE no han confirmat cap vulnerabilitat activa sobre aquest objectiu.")
            return []
        nse_vulns = []
        for finding in findings:
            vuln = VulnerabilityCorrelator.vulnerability_from_nse_finding(finding)
            ip = finding["ip"]
            self.app_state.add_finding_by_ip_port(ip, finding["port"], finding["protocol"], vuln)
            service_label = f"{finding['port_label']} (NSE: {finding['script_id']})"
            self._add_row((ip, service_label, vuln))
            nse_vulns.append(vuln)
        self.log_console.log(f"S'han afegit {len(findings)} troballa(es) confirmada(es) activament per NSE.")
        return nse_vulns

    # ------------------------------------------------------------------ #
    # Taula de resultats + filtre
    # ------------------------------------------------------------------ #
    def _add_row(self, ref):
        values = self._row_values(ref)
        self._all_rows.append((values, ref))
        if self._matches_filter(values):
            self._row_refs[self.tree.insert("", "end", values=values, tags=(self._row_tag(values),))] = ref

    def sync_with_session(self):
        """Mostra totes les troballes de la sessió (p. ex. les de la modalitat 4 de l'Auditoria de Xarxa)."""
        self._all_rows = []
        for host in self.app_state.session.hosts:
            for service in host.services:
                label = f"{service.port}/{service.protocol} {service.product or service.service_name}"
                for vuln in service.vulnerabilities:
                    ref = (host.ip, label, vuln)
                    self._all_rows.append((self._row_values(ref), ref))
        for ip, port, protocol, vuln in self.app_state.session.false_positives:  # al final, en gris
            ref = (ip, f"{port}/{protocol}", vuln)
            self._all_rows.append((self._row_values(ref), ref))
        self._apply_filter()

    def _refresh_rows(self):
        """Torna a generar les files (p. ex. després de traduir les descripcions)."""
        self._all_rows = [(self._row_values(ref), ref) for _values, ref in self._all_rows]
        self._apply_filter()

    def _matches_filter(self, values):
        query = self.filter_entry.get().strip().lower()
        if not query:
            return True
        return any(query in str(v).lower() for v in values)

    def _apply_filter(self):
        for row in self.tree.get_children():
            self.tree.delete(row)
        self._row_refs.clear()
        for values, ref in self._all_rows:
            if self._matches_filter(values):
                self._row_refs[self.tree.insert("", "end", values=values, tags=(self._row_tag(values),))] = ref

    def _clear_filter(self):
        self.filter_entry.delete(0, "end")
        self._apply_filter()
