#!/usr/bin/env python3
"""Enumeració d'equips Windows i Samba (SMB/NetBIOS) amb enum4linux, des del terminal (SentinelX Audit Suite).

Fa servir el mòdul core/enum4linux.py, el mateix que la pestanya Enumeració SMB de l'aplicació.
Cada enumeració es desa en una sessió de SentinelX (enumeracions_smb.json, a la carpeta de
configuració), que es pot obrir a la pestanya Informes amb «Carregar Sessió». Amb l'opció 3 es
pot exportar l'últim resultat en JSON.

Ús (des de la carpeta de SentinelX):
  venv/bin/python3 enumeracio_smb.py

Feu-lo servir només sobre equips que tingueu autorització per auditar.
"""
import getpass
import json
import sys

from core.enum4linux import DEFAULT_OPTIONS, DEFAULT_RID_RANGE, OPTIONS, Enum4linuxError, build_command
from core.enum4linux import display_command, install, install_hint, is_available, is_range, load_history
from core.enum4linux import run_range, save_to_history, tree_lines, validate_rid_range, validate_target
from core.enum4linux import validate_username

ultims = []


def enumeracio_smb():
    global ultims
    print("\n=== ENUMERACIÓ SMB / NETBIOS (enum4linux) ===")

    if not is_available():
        print(install_hint())
        if input("Vols descarregar enum4linux a tools/ ara? [s/N] ").strip().lower() != "s":
            return None
        try:
            print(install())
        except Enum4linuxError as exc:
            print(f"Error: {exc}")
        if not is_available():
            return None

    try:
        objectiu = validate_target(input("Introdueix l'adreça IP, el nom de l'equip o el rang (p. ex. 192.168.1.0/24): "))
        opcions = tria_opcions()
        rid = validate_rid_range(input(f"Rang de RID (en blanc: {DEFAULT_RID_RANGE}): ")) if "rid" in opcions else \
            DEFAULT_RID_RANGE
        usuari = validate_username(input("Usuari (en blanc per a una sessió nul·la): "))
        contrasenya = getpass.getpass("Contrasenya: ") if usuari else ""
    except Enum4linuxError as exc:
        print(f"Error: {exc}")
        return None

    mostra_comanda = objectiu if not is_range(objectiu) else "<equip>"
    print(f"\n[*] Comanda: {display_command(build_command(mostra_comanda, opcions, usuari, contrasenya, rid), contrasenya)}")
    if is_range(objectiu):
        print(f"[*] Buscant amb nmap els equips del rang {objectiu} amb el port 139 o 445 obert...")

    def per_equip(index, total, equip):
        print(f"\n[+] Executant enum4linux contra {equip} ({index} de {total})...", flush=True)

    try:
        equips, resultats = run_range(objectiu, opcions, usuari, contrasenya, rid, on_host=per_equip)
    except Enum4linuxError as exc:
        print(f"Error: {exc}")
        return None
    if not equips:
        print("No s'ha trobat cap equip amb el port 139 o 445 obert.")
        return None
    if not resultats:
        print("enum4linux no ha pogut enumerar cap equip.")
        return None

    for dades in resultats:
        mostra(dades)
    ultims = resultats
    print(f"\n[+] Resultats desats a {save_to_history(resultats)}")
    return resultats


def tria_opcions():
    print("\nQuè vols enumerar? Escriu els números separats per comes (en blanc: les opcions per defecte).")
    for numero, (clau, flag, nom, _) in enumerate(OPTIONS, 1):
        marca = "*" if clau in DEFAULT_OPTIONS else " "
        print(f"  {numero}. [{marca}] {nom} ({flag})")
    text = input("Opcions: ").strip()
    if not text:
        return list(DEFAULT_OPTIONS)
    triades = []
    for part in text.split(","):
        part = part.strip()
        if not part.isdigit() or not 1 <= int(part) <= len(OPTIONS):
            raise Enum4linuxError(f"L'opció «{part}» no és vàlida.")
        triades.append(OPTIONS[int(part) - 1][0])
    return triades


def historial():
    enumeracions = load_history().smb_enums
    if not enumeracions:
        print("\nEncara no hi ha cap enumeració desada.")
        return
    print("\n--- ENUMERACIONS DESADES ---")
    for numero, dades in enumerate(enumeracions, 1):
        resum = dades["resum"]
        print(f"{numero}. {dades['objectiu']} ({dades['data'][:16].replace('T', ' ')}): {resum['usuaris']} usuari(s), "
              f"{resum['recursos']} recurs(os), {resum['explotables']} explotable(s)")
    opcio = input("\nNúmero de l'enumeració que vols veure (en blanc per tornar): ").strip()
    if opcio.isdigit() and 1 <= int(opcio) <= len(enumeracions):
        mostra(enumeracions[int(opcio) - 1])


def exporta():
    if not ultims:
        print("\nPrimer fes una enumeració (opció 1).")
        return
    fitxer = input("Nom del fitxer JSON (en blanc: enumeracio_smb.json): ").strip() or "enumeracio_smb.json"
    with open(fitxer, "w", encoding="utf-8") as sortida:
        json.dump([{k: v for k, v in r.items() if k != "sortida"} for r in ultims], sortida, ensure_ascii=False,
                  indent=2)
    print(f"[+] Exportat a {fitxer}")


def mostra(dades):
    print("=" * 70)
    for linia in tree_lines(dades):
        print(linia)
    print("=" * 70)


def menu():
    while True:
        print("\n--- MENÚ D'ENUMERACIÓ SMB ---")
        print("1. Enumerar un equip o un rang de xarxa")
        print("2. Veure les enumeracions desades")
        print("3. Exportar l'última enumeració a JSON")
        print("0. Sortir")
        opcio = input("\nSelecciona una opció (0-3): ").strip()
        if opcio == "0":
            return
        if opcio == "1":
            enumeracio_smb()
        elif opcio == "2":
            historial()
        elif opcio == "3":
            exporta()
        else:
            print("Opció no vàlida.")


if __name__ == "__main__":
    try:
        menu()
    except (KeyboardInterrupt, EOFError):
        print("\nFins aviat.")
        sys.exit(0)
