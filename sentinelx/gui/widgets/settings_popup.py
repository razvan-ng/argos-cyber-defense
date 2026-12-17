"""Configuració opcional (claus i tokens) en una finestra emergent que s'obre amb una rodeta."""
import tkinter

import customtkinter as ctk

from gui.theme import COLOR_BORDER, COLOR_PRIMARY_DARK, COLOR_TEXT_MUTED, FONT_DISPLAY_FAMILY


class SettingsPopup(ctk.CTkToplevel):
    """Es crea amagada i només s'amaga en tancar-la: els camps de dins sempre existeixen."""

    def __init__(self, master, title):
        super().__init__(master)
        self.withdraw()
        self.title(title)
        self.resizable(False, False)
        self.transient(master.winfo_toplevel())
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.pack(fill="both", expand=True, padx=18, pady=16)
        ctk.CTkLabel(self.body, text=title, font=(FONT_DISPLAY_FAMILY, 15, "bold"),
                     text_color=COLOR_PRIMARY_DARK).pack(anchor="w", pady=(0, 6))

    def open(self):
        root = self.master.winfo_toplevel()
        self.update_idletasks()
        x = root.winfo_rootx() + (root.winfo_width() - self.winfo_reqwidth()) // 2
        y = root.winfo_rooty() + (root.winfo_height() - self.winfo_reqheight()) // 3
        self.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        self.deiconify()
        self.lift()
        self.after(150, self._grab)

    def _grab(self):
        try:
            self.grab_set()
        except tkinter.TclError:
            pass

    def close(self):
        try:
            self.grab_release()
        except tkinter.TclError:
            pass
        self.withdraw()


def gear_button(master, command):
    return ctk.CTkButton(master, text="⚙", width=30, height=30, font=("Segoe UI", 18), fg_color="transparent",
                         hover_color=COLOR_BORDER, text_color=COLOR_TEXT_MUTED, command=command)
