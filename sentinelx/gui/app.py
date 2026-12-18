"""Finestra principal de SentinelX Audit Suite."""
import os
import sys
import threading
import tkinter
from tkinter import messagebox

import customtkinter as ctk

from core import cancel as stoppable
from core.app_state import AppState
from core.updates import UpdateCheckError, check_latest
from gui.tabs.about_tab import AboutTab
from gui.tabs.dashboard_tab import DashboardTab
from gui.tabs.network_tab import NetworkTab
from gui.tabs.osint_tab import OsintTab
from gui.tabs.portal_tab import PortalTab
from gui.tabs.recon_tab import ReconTab
from gui.tabs.smb_tab import SmbTab
from gui.tabs.ssh_tab import SshTab
from gui.tabs.system_tab import SystemTab
from gui.tabs.telegram_tab import TelegramTab
from gui.tabs.vuln_tab import VulnTab
from gui.theme import APP_NAME, APP_VERSION, COMPANY_NAME, apply_theme, fix_mouse_wheel
from gui.theme import COLOR_ACCENT, COLOR_ACCENT_HOVER, COLOR_BACKGROUND, COLOR_DANGER, COLOR_HEADER, COLOR_SUCCESS
from gui.theme import FONT_DISPLAY_FAMILY
from gui.theme import LOGO_ICON_ICO, LOGO_ICON_PNG, LOGO_SYMBOL_DARK, load_logo
from gui.widgets.dependency_dialog import DependencyDialog
from gui.widgets.update_dialog import UpdateDialog
from utils.resources import resource_path

TAB_DASHBOARD = "Tauler"
TAB_PORTAL = "Expedients"
TAB_RECON = "Reconeixement passiu"
TAB_OSINT = "OSINT"
TAB_SSH = "Auditoria SSH"
TAB_SMB = "Enumeració SMB"
TAB_TELEGRAM = "Telegram"


class SentinelXApp(ctk.CTk):
    def __init__(self):
        super().__init__(className="sentinelx")  # classe de finestra = StartupWMClass del .desktop
        apply_theme()
        fix_mouse_wheel(self)
        self.configure(fg_color=COLOR_BACKGROUND)
        self.title(f"{APP_NAME} — {COMPANY_NAME}")
        self.geometry("1200x760")
        self.minsize(1000, 640)
        self._set_window_icon()
        self.app_state = AppState()

        self._build_header()
        self._build_tabs()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self.after(300, self._show_dependency_check)
        self.after(500, self._watch_running)
        self.after(4000, self._check_updates)

    def _build_header(self):
        header = ctk.CTkFrame(self, height=60, fg_color=COLOR_HEADER, corner_radius=0)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)
        logo = load_logo(LOGO_SYMBOL_DARK, size=(46, 46))
        if logo:
            ctk.CTkLabel(header, text="", image=logo).pack(side="left", padx=(16, 0))
        ctk.CTkLabel(
            header, text=f" {APP_NAME}", font=(FONT_DISPLAY_FAMILY, 19, "bold"), text_color="white"
        ).pack(side="left", padx=(8, 16))
        ctk.CTkLabel(
            header, text=f"{COMPANY_NAME.upper()}  ", font=(FONT_DISPLAY_FAMILY, 12, "bold"), text_color=COLOR_ACCENT
        ).pack(side="right", padx=16)
        # Desa l'auditoria a l'expedient obert amb l'informe tècnic i l'informe per a l'empresa (IA)
        self.sync_btn = ctk.CTkButton(
            header, text="Sincronitza amb el portal", width=200, command=self._sync_portal,
            fg_color=COLOR_ACCENT, hover_color=COLOR_ACCENT_HOVER, text_color=COLOR_HEADER,
            font=(FONT_DISPLAY_FAMILY, 13, "bold"),
        )
        self.sync_btn.pack(side="right")
        self.sync_label = ctk.CTkLabel(header, text="", font=(FONT_DISPLAY_FAMILY, 12), text_color="#8196AD")
        self.sync_label.pack(side="right", padx=12)
        # Atura qualsevol anàlisi en curs; només es veu mentre n'hi ha alguna
        self.stop_btn = ctk.CTkButton(header, text="Atura", width=90, command=self._stop_all,
                                      fg_color=COLOR_DANGER, hover_color="#A3241F", text_color="white",
                                      font=(FONT_DISPLAY_FAMILY, 13, "bold"))
        self._stop_shown = False
        # Expedient i equip de treball en dues línies: en una sola fila no hi cabien i es tallaven
        info = ctk.CTkFrame(header, fg_color="transparent")
        info.pack(side="right", padx=12)
        self.expedient_label = ctk.CTkLabel(info, text="", height=18, font=(FONT_DISPLAY_FAMILY, 12, "bold"),
                                            text_color=COLOR_ACCENT)
        self.expedient_label.pack(anchor="e")
        self.work_label = ctk.CTkLabel(info, text="", height=18, font=(FONT_DISPLAY_FAMILY, 12, "bold"), text_color="white")
        self.work_label.pack(anchor="e")
        self.expedient_label.bind("<Button-1>", lambda _e: self.switch_tab(TAB_PORTAL))
        ctk.CTkLabel(header, text=f"v{APP_VERSION}", font=(FONT_DISPLAY_FAMILY, 11), text_color="#8196AD").pack(side="left")
        # Línia d'accent en cian sota la capçalera, com a la web corporativa
        ctk.CTkFrame(self, height=3, fg_color=COLOR_ACCENT, corner_radius=0).pack(fill="x", side="top")

    def _set_window_icon(self):
        """Icona de la finestra i de la barra de tasques amb el símbol d'Argos."""
        try:
            if sys.platform.startswith("win"):
                self.iconbitmap(resource_path(LOGO_ICON_ICO))
            else:
                self._icon_photo = tkinter.PhotoImage(file=resource_path(LOGO_ICON_PNG))
                self.iconphoto(True, self._icon_photo)
        except tkinter.TclError:
            pass  # si falta el fitxer, es manté la icona per defecte

    def _build_tabs(self):
        self.tabview = ctk.CTkTabview(
            self, command=self._on_tab_changed, anchor="nw", fg_color=COLOR_BACKGROUND,
        )
        self.tabview.pack(fill="both", expand=True, padx=12, pady=(10, 8))

        tab_dashboard = self.tabview.add(TAB_DASHBOARD)
        tab_portal = self.tabview.add(TAB_PORTAL)
        tab_recon = self.tabview.add(TAB_RECON)
        tab_osint = self.tabview.add(TAB_OSINT)
        tab_network = self.tabview.add("Auditoria de Xarxa")
        tab_ssh = self.tabview.add(TAB_SSH)
        tab_smb = self.tabview.add(TAB_SMB)
        tab_system = self.tabview.add("Sistema Local")
        tab_vuln = self.tabview.add("Vulnerabilitats i CVE")
        tab_telegram = self.tabview.add(TAB_TELEGRAM)
        tab_about = self.tabview.add("Quant a / Crèdits")

        self.dashboard_tab = DashboardTab(tab_dashboard, self.app_state, switch_tab=self.switch_tab)
        self.dashboard_tab.pack(fill="both", expand=True)
        self.portal_tab = PortalTab(tab_portal, self.app_state, on_expedient_changed=self._on_expedient_changed,
                                    on_sync_status=self._on_sync_status)
        self.portal_tab.pack(fill="both", expand=True)
        self.recon_tab = ReconTab(tab_recon, self.app_state, on_hosts_changed=self._on_hosts_changed)
        self.recon_tab.pack(fill="both", expand=True)
        OsintTab(tab_osint, self.app_state).pack(fill="both", expand=True)
        self.network_tab = NetworkTab(tab_network, self.app_state, on_hosts_changed=self._on_hosts_changed,
                                      on_work_ip=self.set_work_ip)
        self.network_tab.pack(fill="both", expand=True)
        self.ssh_tab = SshTab(tab_ssh, self.app_state, on_hosts_changed=self._on_hosts_changed)
        self.ssh_tab.pack(fill="both", expand=True)
        self.smb_tab = SmbTab(tab_smb, self.app_state, on_hosts_changed=self._on_hosts_changed)
        self.smb_tab.pack(fill="both", expand=True)
        SystemTab(tab_system, self.app_state).pack(fill="both", expand=True)
        self.vuln_tab = VulnTab(tab_vuln, self.app_state)
        self.vuln_tab.pack(fill="both", expand=True)
        self.telegram_tab = TelegramTab(tab_telegram, self.app_state)
        self.telegram_tab.pack(fill="both", expand=True)
        AboutTab(tab_about).pack(fill="both", expand=True)

        self.tabview.set(TAB_DASHBOARD)

    def switch_tab(self, name):
        self.tabview.set(name)
        self._on_tab_changed()

    def _on_tab_changed(self):
        current = self.tabview.get()
        if current == TAB_DASHBOARD:
            self.dashboard_tab.refresh()
        elif current == TAB_PORTAL:
            self.portal_tab.refresh()
        elif current == TAB_SSH:
            self.ssh_tab.sync_with_session()
        elif current == TAB_SMB:
            self.smb_tab.sync_with_session()
        elif current == TAB_TELEGRAM:
            self.telegram_tab.refresh()

    def _on_expedient_changed(self):
        """Quan s'obre o es tanca un expedient, les altres pestanyes mostren la sessió nova."""
        expedient = self.app_state.active_expedient or {}
        company = (expedient.get("empresa") or {}).get("nom", "")
        company = company if len(company) <= 22 else company[:21] + "…"
        self.expedient_label.configure(
            text=f"Expedient {expedient.get('codi', '')}" + (f" | {company}" if company else "")
            if expedient else "", cursor="hand2" if expedient else "")
        self.network_tab.sync_with_session()
        self.ssh_tab.sync_with_session()
        self.smb_tab.sync_with_session()
        self.recon_tab.sync_with_session()
        self.dashboard_tab.refresh()

    def _on_hosts_changed(self):
        """Quan un escaneig o el reconeixement passiu afegeix equips, la resta de pestanyes els mostren."""
        self.network_tab.sync_with_session()
        self.vuln_tab.sync_with_session()
        self.dashboard_tab.refresh()

    def _watch_running(self):
        names = stoppable.running()
        if names and not self._stop_shown:
            self.stop_btn.pack(side="right", padx=(0, 12), before=self.sync_label)
        elif not names and self._stop_shown:
            self.stop_btn.pack_forget()
        self._stop_shown = bool(names)
        if names:
            self.stop_btn.configure(text="Atura" if len(names) == 1 else f"Atura ({len(names)})")
        self.after(400, self._watch_running)

    def _stop_all(self):
        names = stoppable.running()
        if names and messagebox.askyesno("Atura", "Voleu aturar: " + ", ".join(names) + "?", parent=self):
            stoppable.stop_all()

    def set_work_ip(self, ip):
        """Equip de treball: les pestanyes de xarxa, SSH, SMB i l'escaneig NSE fan servir aquesta IP."""
        current = self.app_state.work_ip
        if ip == current:
            messagebox.showinfo("Equip de treball", f"Ja esteu treballant sobre {ip}.", parent=self)
            return
        question = f"Ara treballeu sobre {current}. Voleu canviar a {ip}?" if current else f"Voleu treballar sobre {ip}?"
        if not messagebox.askyesno("Equip de treball", question, parent=self):
            return
        self.app_state.work_ip = ip
        for entry in (self.network_tab.target_entry, self.ssh_tab.host_entry, self.smb_tab.target_entry,
                      self.vuln_tab.nse_target_entry):
            entry.delete(0, "end")
            entry.insert(0, ip)
        self.work_label.configure(text=f"Equip: {ip}")

    def _on_close(self):
        """En tancar, avisa si l'expedient obert té canvis sense sincronitzar a mà (sense PDF al portal)."""
        if self.portal_tab._busy:
            return self.after(300, self._on_close)  # p. ex. un desat automàtic en curs
        if not self.portal_tab.needs_manual_sync():
            return self.destroy()
        answer = messagebox.askyesnocancel(
            "Canvis sense sincronitzar",
            "L'auditoria té canvis sense sincronitzar amb el portal.\n\nSí: sincronitza i tanca | No: tanca igualment | Cancel·la: torna al programa",
            parent=self,
        )
        if answer is None:
            return
        if not answer:
            return self.destroy()
        problem = self.portal_tab.sync_now()
        if problem:
            self.switch_tab(TAB_PORTAL)
            return messagebox.showinfo("Sincronitza amb el portal", problem, parent=self)
        self._close_when_synced()

    def _close_when_synced(self):
        if self.portal_tab._busy:
            return self.after(300, self._close_when_synced)
        if self.portal_tab.needs_manual_sync():  # la sincronització ha fallat: no es tanca
            self.switch_tab(TAB_PORTAL)
            return messagebox.showerror("Sincronitza amb el portal",
                                        "No s'ha pogut sincronitzar. Reviseu el registre d'Expedients.", parent=self)
        self.destroy()

    def _sync_portal(self):
        problem = self.portal_tab.sync_now()
        if problem:
            self.switch_tab(TAB_PORTAL)
            messagebox.showinfo("Sincronitza amb el portal", problem, parent=self)

    def _on_sync_status(self, text, color, busy):
        self.sync_btn.configure(state="disabled" if busy else "normal",
                                text="Sincronitzant..." if busy else "Sincronitza amb el portal")
        # Colors més clars perquè es llegeixin sobre la capçalera fosca
        self.sync_label.configure(text=text, text_color={COLOR_SUCCESS: "#6FCF97", COLOR_DANGER: "#FF8A80"}.get(color, "#8196AD"))

    def _show_dependency_check(self):
        DependencyDialog(self, on_continue=lambda: None)

    def _check_updates(self):
        """Comprova en segon pla si hi ha una versió nova de SentinelX a GitHub."""
        def worker():
            try:
                info = check_latest(APP_VERSION)
            except UpdateCheckError:
                return  # sense connexió o encara sense versions publicades: no cal molestar
            if info["newer"]:
                self.after(0, lambda: self._notify_update(info))

        threading.Thread(target=worker, daemon=True).start()

    def _notify_update(self, info):
        UpdateDialog(self, info)


def run():
    # Sense terminal (obert des del menú d'aplicacions), sudo demana la contrasenya amb una finestra
    if not sys.stdin or not sys.stdin.isatty():
        os.environ["PATH"] = resource_path(os.path.join("utils", "bin")) + os.pathsep + os.environ.get("PATH", "")
        os.environ.setdefault("SUDO_ASKPASS", resource_path(os.path.join("utils", "askpass.sh")))
        os.environ["SENTINELX_PYTHON"] = sys.executable
    app = SentinelXApp()
    app.mainloop()
