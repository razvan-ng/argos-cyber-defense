"""Taula (ttk.Treeview) que no desborda: el text que no cap a la columna acaba en «…».

item() continua retornant el text sencer, de manera que el detail de la fila, els filtres i les
còpies fan servir el valor complet. Quan la taula o una columna canvien de mida, es torna a ajustar.
"""
from tkinter import font as tkfont
from tkinter import ttk

from gui.theme import FONT_BODY

ELLIPSIS = "…"
MARGIN = 16  # marge intern de la cel·la, en píxels
INDENT = 20  # sagnat de cada nivell de la columna d'arbre


class Table(ttk.Treeview):
    def __init__(self, master=None, **kwargs):
        super().__init__(master, **kwargs)
        self._full = {}  # element -> [text, valors] sencers
        self._pending = None
        # Mesura amb la lletra negreta: és la més ampla que fan servir les files (p. ex. els equips)
        self._font = tkfont.Font(family=FONT_BODY[0], size=10, weight="bold")
        self.bind("<Configure>", lambda _e: self._schedule(), add="+")
        self.bind("<ButtonRelease-1>", lambda _e: self._schedule(), add="+")  # columna redimensionada

    # ------------------------------------------------------------------ #
    def insert(self, parent, index, iid=None, **kw):
        item = super().insert(parent, index, iid=iid, **kw)
        self._full[item] = [kw.get("text", ""), list(kw.get("values", ()))]
        self._fit(item)
        return item

    def item(self, item, option=None, **kw):
        full = self._full.get(item)
        if full is not None and ("text" in kw or "values" in kw):
            full[0] = kw.pop("text", full[0])
            full[1] = list(kw.pop("values", full[1]))
            result = super().item(item, option, **kw) if (option or kw) else None
            self._fit(item)
            return result
        if full is None or kw:
            return super().item(item, option, **kw)
        if option == "text":
            return full[0]
        if option == "values":
            return tuple(full[1])
        if option is None:
            data = super().item(item)
            data.update(text=full[0], values=list(full[1]))
            return data
        return super().item(item, option)

    def delete(self, *items):
        stack = list(items)
        while stack:
            current = stack.pop()
            self._full.pop(current, None)
            stack.extend(self.get_children(current))
        super().delete(*items)

    # ------------------------------------------------------------------ #
    def _schedule(self):
        if self._pending is None:
            self._pending = self.after(80, self._fit_all)

    def _fit_all(self):
        self._pending = None
        for item in list(self._full):
            if self.exists(item):
                self._fit(item)

    def _fit(self, item):
        text, values = self._full[item]
        columns = self["columns"]
        shown = [self._clip(value, self.column(column, "width")) for column, value in zip(columns, values)]
        kw = {"values": shown + list(values[len(columns):])}
        if "tree" in str(self["show"]):
            depth, parent = 0, self.parent(item)
            while parent:
                depth, parent = depth + 1, self.parent(parent)
            kw["text"] = self._clip(text, self.column("#0", "width") - INDENT * (depth + 1))
        super().item(item, **kw)

    def _clip(self, value, width):
        text = str(value)
        room = width - MARGIN
        if self._font.measure(text) <= room:
            return value
        low, high = 0, len(text)
        while low < high:  # el prefix més llarg que hi cap amb «…»
            middle = (low + high + 1) // 2
            if self._font.measure(text[:middle].rstrip() + ELLIPSIS) <= room:
                low = middle
            else:
                high = middle - 1
        return text[:low].rstrip() + ELLIPSIS if low else ELLIPSIS
