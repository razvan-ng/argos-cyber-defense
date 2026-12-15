"""Finestra de contrasenya per a sudo quan SentinelX s'obre sense terminal (des del menú d'aplicacions).

sudo l'executa (variable SUDO_ASKPASS) i llegeix la contrasenya de la sortida estàndard. Si es cancel·la, surt amb codi 1 i sudo no executa res.
"""
import sys
import tkinter

root = tkinter.Tk(className="sentinelx")
root.title("SentinelX: permisos d'administrador")
root.resizable(False, False)
result = {}

tkinter.Label(root, text="Aquesta acció necessita permisos d'administrador.", font=("Segoe UI", 11, "bold")).pack(
    padx=20, pady=(16, 4), anchor="w")
tkinter.Label(root, text="Contrasenya del vostre usuari:").pack(padx=20, anchor="w")
entry = tkinter.Entry(root, show="•", width=36)
entry.pack(padx=20, pady=8)
buttons = tkinter.Frame(root)
buttons.pack(padx=20, pady=(0, 16), anchor="e")


def accept(_event=None):
    result["password"] = entry.get()
    root.destroy()


tkinter.Button(buttons, text="Cancel·la", command=root.destroy).pack(side="left", padx=4)
tkinter.Button(buttons, text="D'acord", command=accept, default="active").pack(side="left", padx=4)
root.bind("<Return>", accept)
root.bind("<Escape>", lambda _event: root.destroy())
entry.focus_force()
root.attributes("-topmost", True)
root.mainloop()

if "password" not in result:
    sys.exit(1)
print(result["password"])
