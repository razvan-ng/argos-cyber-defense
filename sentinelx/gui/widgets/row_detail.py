"""Text sencer de la fila seleccionada d'una taula (les cel·les llargues hi queden tallades)."""
import customtkinter as ctk

from gui.theme import COLOR_PRIMARY_DARK


def row_text(tree, item):
    """«Pare | Element | valor | valor» amb les cel·les no buides de la fila."""
    parent = tree.parent(item)
    parts = [tree.item(parent, "text") if parent else "", tree.item(item, "text"), *tree.item(item, "values")]
    return " | ".join(str(part) for part in parts if str(part).strip())


def row_detail(parent, tree, text_for=None):
    """Etiqueta que mostra el text sencer de la fila seleccionada de `tree`. L'ha de col·locar qui la crida."""
    text_for = text_for or (lambda item: row_text(tree, item))
    label = ctk.CTkLabel(parent, text="", anchor="w",
                         justify="left", wraplength=1100, text_color=COLOR_PRIMARY_DARK)

    def show(_event=None):
        selection = tree.selection()
        label.configure(text=text_for(selection[0]) if selection else "")

    tree.bind("<<TreeviewSelect>>", show, add="+")
    return label
