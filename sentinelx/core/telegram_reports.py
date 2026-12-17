"""Converteix els resultats de les pestanyes Auditoria SSH i Enumeració SMB en missatges de Telegram."""
from core import enum4linux, ssh_audit


def ssh_payload(audit):
    """(eina, objectiu, troballes, línies informatives) d'una auditoria d'ssh-audit."""
    srv = audit["servidor"]
    r = audit["resum"]
    info = [f"🖧 Servidor: {srv.get('programari') or srv.get('banner') or 'desconegut'}",
            f"🔐 Algorismes: {r['obsolets']} obsolets | {r['avisos']} avisos | {r['correctes']} correctes | {r['cves']} CVE"]
    methods = ", ".join(m["nom"] for m in audit.get("autenticacio", {}).get("metodes", []))
    if methods:
        info.append(f"🔑 Autenticació: {methods}")
    return "ssh-audit", audit["objectiu"], ssh_audit.findings(audit), info


def smb_payload(result):
    """(eina, objectiu, troballes, línies informatives) d'una enumeració d'enum4linux."""
    r = result["resum"]
    info = [f"📂 Recursos: {r['recursos']} ({r['recursos_accessibles']} accessibles) | 👥 Usuaris: {r['usuaris']} | Grups: {r['grups']}"]
    if result.get("sessio_nulla"):
        info.append("⚠️ Sessió nul·la permesa")
    return "enum4linux", result["objectiu"], enum4linux.findings(result), info
