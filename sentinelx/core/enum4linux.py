"""Enumeració de sistemes Windows i Samba (SMB/NetBIOS) amb enum4linux.

enum4linux (https://github.com/CiscoCXSecurity/enum4linux) és l'eina de Kali que fa servir les
utilitats de Samba (smbclient, rpcclient, net i nmblookup) per obtenir d'un equip Windows o Samba
el grup de treball o domini, la informació del sistema operatiu, els usuaris i els grups, els
recursos compartits (shares) i la política de contrasenyes, aprofitant les sessions nul·les i les
configuracions febles d'SMB.

SentinelX no la reimplementa: construeix la comanda amb les opcions triades, l'executa amb
subprocess i en converteix la sortida de text a dades estructurades (diccionaris que es desen en
JSON a la sessió), i en treu les troballes de l'auditoria. Ho fan servir la pestanya
«Enumeració SMB» i l'script de terminal enumeracio_smb.py.
"""
import datetime
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys

from core import cancel as stoppable
from core.models import Severity, Vulnerability

ENUM4LINUX_URL = "https://github.com/CiscoCXSecurity/enum4linux"
ENUM4LINUX_VERSION = "v0.9.1"
POLENUM_URL = "https://github.com/Wh1t3Fox/polenum"
POLENUM_VERSION = "1.7"
SAMBA_HARDENING_URL = "https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html"
WINDOWS_NULL_SESSION_URL = ("https://learn.microsoft.com/en-us/windows/security/threat-protection/"
                            "security-policy-settings/network-access-restrict-anonymous-access-to-named-pipes-and-shares")

RUN_TIMEOUT = 900  # el RID cycling fa una consulta per RID: pot trigar uns minuts
MAX_RANGE_HOSTS = 256  # rangs de xarxa de com a molt una /24
SMB_PORTS = "139,445"
DEFAULT_RID_RANGE = "500-550,1000-1050"

_SENTINELX_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(_SENTINELX_DIR, "tools")
LOCAL_SCRIPT = os.path.join(TOOLS_DIR, "enum4linux", "enum4linux.pl")
POLENUM_DIR = os.path.join(TOOLS_DIR, "polenum")
TOOLS_BIN = os.path.join(TOOLS_DIR, "bin")  # embolcall «polenum» que enum4linux busca al PATH

# Opcions d'enumeració: clau, opció d'enum4linux, nom i si és activa per defecte
OPTIONS = [
    ("usuaris", "-U", "Usuaris", True),
    ("grups", "-G", "Grups i membres", True),
    ("recursos", "-S", "Recursos compartits (shares)", True),
    ("politica", "-P", "Política de contrasenyes", True),
    ("so", "-o", "Sistema operatiu", True),
    ("netbios", "-n", "Noms NetBIOS (nmblookup)", True),
    ("impressores", "-i", "Impressores", False),
    ("rid", "-r", "RID cycling", True),
    ("detallat", "-d", "Detall d'usuaris i recursos", False),
]
OPTION_NAMES = {key: name for key, _, name, _ in OPTIONS}
DEFAULT_OPTIONS = [key for key, _, _, default in OPTIONS if default]

# Eines de Samba de les quals depèn enum4linux, i paquet que les conté a Ubuntu i Kali
SAMBA_TOOLS = {"smbclient": "smbclient", "rpcclient": "smbclient", "net": "samba-common-bin",
               "nmblookup": "samba-common-bin"}

ALT, MITJA, BAIX = "alt", "mitja", "baix"  # nivell de risc de cada element
RISK_LABELS = {ALT: "Explotable", MITJA: "Sensible", BAIX: ""}

_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]*$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_HEADING_RE = re.compile(r"^\s*=+\(\s*(.+?)\s*\)=+\s*$")


class Enum4linuxError(Exception):
    """Error amb un missatge apte per mostrar a l'usuari."""


# ---------------------------------------------------------------------- #
# Instal·lació
# ---------------------------------------------------------------------- #
def find_command():
    """Comanda per executar enum4linux: el del sistema (Kali) o el que es descarrega a tools/."""
    path = shutil.which("enum4linux") or shutil.which("enum4linux.pl")
    if path:
        return [path]
    perl = shutil.which("perl")
    if perl and os.path.isfile(LOCAL_SCRIPT):
        return [perl, LOCAL_SCRIPT]
    return None


def missing_samba_tools():
    """Eines de Samba que falten, amb el paquet que les instal·la."""
    return {tool: package for tool, package in SAMBA_TOOLS.items() if shutil.which(tool) is None}


def is_available():
    return find_command() is not None and not missing_samba_tools()


def polenum_available():
    return shutil.which("polenum", path=_tool_path()) is not None


def install_hint():
    missing = missing_samba_tools()
    if missing:
        packages = " ".join(sorted(set(missing.values())))
        return (f"Falten eines de Samba ({', '.join(missing)}). Instal·leu-les amb «sudo apt install {packages}» "
                "o executeu ./install_dependencies.sh.")
    if find_command() is None:
        return "enum4linux no està instal·lat. Feu clic a «Instal·la enum4linux» o executeu ./install_dependencies.sh."
    return ""


def install():
    """Descarrega enum4linux (i polenum, per a la política de contrasenyes) a tools/. Retorna el missatge.

    No cal ser administrador: enum4linux és un script de Perl. Les eines de Samba, en canvi, són
    paquets del sistema i les instal·la install_dependencies.sh (o «sudo apt install smbclient»).
    """
    if shutil.which("git") is None:
        raise Enum4linuxError("Cal git per descarregar enum4linux. Instal·leu-lo amb «sudo apt install git».")
    os.makedirs(TOOLS_DIR, exist_ok=True)
    messages = []
    if find_command() is None:
        _clone(ENUM4LINUX_URL, ENUM4LINUX_VERSION, os.path.join(TOOLS_DIR, "enum4linux"))
        messages.append(f"enum4linux {ENUM4LINUX_VERSION} descarregat a tools/enum4linux.")
    if not polenum_available():
        try:
            install_polenum()
            messages.append(f"polenum {POLENUM_VERSION} instal·lat (política de contrasenyes completa).")
        except Enum4linuxError as exc:
            messages.append(f"polenum no s'ha pogut instal·lar ({exc}); la política de contrasenyes serà parcial.")
    hint = install_hint()
    if hint:
        messages.append(hint)
    return " ".join(messages) or "enum4linux ja estava instal·lat."


def install_polenum():
    """polenum (amb la llibreria impacket al venv) i l'embolcall tools/bin/polenum que crida enum4linux."""
    result = _run([sys.executable, "-m", "pip", "install", "impacket"], 600)
    if result.returncode != 0:
        raise Enum4linuxError("pip no ha pogut instal·lar impacket")
    if not os.path.isfile(os.path.join(POLENUM_DIR, "polenum.py")):
        _clone(POLENUM_URL, POLENUM_VERSION, POLENUM_DIR)
    os.makedirs(TOOLS_BIN, exist_ok=True)
    wrapper = os.path.join(TOOLS_BIN, "polenum")
    # Amb la contrasenya buida (sessió nul·la) polenum la demana pel terminal: se li passa una línia
    # en blanc, i els avisos de getpass (stderr) no han d'embrutar la sortida d'enum4linux.
    with open(wrapper, "w", encoding="utf-8") as handle:
        handle.write(f'#!/bin/sh\nprintf \'\\n\' | "{sys.executable}" "{os.path.join(POLENUM_DIR, "polenum.py")}" '
                     '"$@" 2>/dev/null\n')
    os.chmod(wrapper, 0o755)


def _clone(url, version, destination):
    if os.path.isdir(destination):
        shutil.rmtree(destination)  # descàrrega anterior incompleta
    result = _run(["git", "clone", "--quiet", "--depth", "1", "--branch", version, url, destination], 300)
    if result.returncode != 0:
        detail = (result.stderr or "").strip().splitlines()[-1:] or [""]
        raise Enum4linuxError(f"No s'ha pogut descarregar {url}. {detail[0]}".strip())


def _run(command, timeout):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Enum4linuxError(f"No s'ha pogut executar {command[0]}: {exc}") from exc


def _tool_path():
    """PATH amb tools/bin (polenum) i el venv, perquè enum4linux trobi les seves dependències."""
    return os.pathsep.join([TOOLS_BIN, os.path.dirname(sys.executable), os.environ.get("PATH", "")])


# ---------------------------------------------------------------------- #
# Validació de l'objectiu i de les opcions
# ---------------------------------------------------------------------- #
def validate_target(text):
    """IP, nom de host o rang de xarxa en notació CIDR (com a molt una /24). Mai opcions d'enum4linux."""
    target = (text or "").strip()
    if not target:
        raise Enum4linuxError("Escriviu l'adreça IP, el nom de l'equip o el rang de xarxa (p. ex. 192.168.1.0/24).")
    if "/" in target:
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            raise Enum4linuxError(f"«{target}» no és un rang de xarxa vàlid (p. ex. 192.168.1.0/24).") from None
        if network.num_addresses > MAX_RANGE_HOSTS:
            raise Enum4linuxError(f"El rang {network} és massa gran: com a molt /24 ({MAX_RANGE_HOSTS} adreces).")
        return str(network)
    if not _HOST_RE.match(target):
        raise Enum4linuxError(f"«{target}» no és una IP, un nom de host ni un rang de xarxa vàlid.")
    return target


def is_range(target):
    return "/" in target


def validate_rid_range(text):
    rid_range = (text or "").strip() or DEFAULT_RID_RANGE
    if not re.match(r"^\d+(-\d+)?(,\d+(-\d+)?)*$", rid_range):
        raise Enum4linuxError(f"El rang de RID «{rid_range}» no és vàlid (p. ex. {DEFAULT_RID_RANGE}).")
    return rid_range


def validate_username(text):
    username = (text or "").strip()
    if username and not re.match(r"^[\w.\-\\@$ ]+$", username):
        raise Enum4linuxError(f"L'usuari «{username}» té caràcters no vàlids.")
    return username


def build_command(host, options, username="", password="", rid_range=DEFAULT_RID_RANGE, executable=None):
    """Llista d'arguments d'enum4linux per a un equip (sense shell: cap valor es pot interpretar com a ordre)."""
    flags = [flag for key, flag, _, _ in OPTIONS if key in options and key != "rid"]
    command = list(executable or find_command() or ["enum4linux"]) + flags
    if "rid" in options:
        command += ["-R", rid_range]
    if username:
        command += ["-u", username, "-p", password]
    return command + [host]


def display_command(command, password=""):
    """Comanda per mostrar a l'usuari, amb «enum4linux» en lloc de la ruta i sense la contrasenya."""
    shown = ["enum4linux"] + [("********" if password and arg == password else arg) for arg in command[1:]]
    if shown[1:2] and shown[1].endswith("enum4linux.pl"):
        shown.pop(1)
    return " ".join(f"'{arg}'" if " " in arg or not arg else arg for arg in shown)


# ---------------------------------------------------------------------- #
# Descobriment d'equips amb SMB en un rang (nmap)
# ---------------------------------------------------------------------- #
def discover_smb_hosts(network):
    """IP del rang que tenen obert el port 139 o 445, amb nmap (python-nmap)."""
    try:
        import nmap
    except ImportError:
        raise Enum4linuxError("Falta la llibreria python-nmap per recórrer un rang. Executeu ./install_dependencies.sh.")
    try:
        scanner = nmap.PortScanner()
        scanner.scan(hosts=network, ports=SMB_PORTS, arguments="-PS139,445 -T4 --open --host-timeout 60s")
    except nmap.PortScannerError as exc:
        raise Enum4linuxError(f"nmap no ha pogut recórrer el rang {network}: {exc}") from exc
    hosts = []
    for ip in scanner.all_hosts():
        ports = scanner[ip].get("tcp", {})
        if any(info.get("state") == "open" for info in ports.values()):
            hosts.append(ip)
    return sorted(hosts, key=ipaddress.ip_address)


# ---------------------------------------------------------------------- #
# Execució
# ---------------------------------------------------------------------- #
def run_enum(host, options=None, username="", password="", rid_range=DEFAULT_RID_RANGE, on_line=None, cancel=None):
    """Executa enum4linux contra un equip i en retorna el resultat estructurat (diccionari).

    on_line(línia) rep cada línia de la sortida a mesura que surt (consola en directe).
    """
    host = validate_target(host)
    if is_range(host):
        raise Enum4linuxError("Per a un rang, feu servir run_range().")
    options = list(options or DEFAULT_OPTIONS)
    username = validate_username(username)
    rid_range = validate_rid_range(rid_range)
    if not is_available():
        raise Enum4linuxError(install_hint())
    command = build_command(host, options, username, password, rid_range)
    env = dict(os.environ, ANSI_COLORS_DISABLED="1", PATH=_tool_path(), LC_ALL="C")
    lines = []
    started = datetime.datetime.now().astimezone()
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                   errors="replace", env=env, stdin=subprocess.DEVNULL)
    except OSError as exc:
        raise Enum4linuxError(f"No s'ha pogut executar enum4linux: {exc}") from exc
    # El vigilant mata el procés encara que no escrigui res (p. ex. polenum penjat)
    killed = stoppable.watch(process, cancel, RUN_TIMEOUT)
    try:
        for raw in process.stdout:
            line = _mask(_ANSI_RE.sub("", raw.rstrip("\n")), password)
            lines.append(line)
            if on_line:
                on_line(line)
        process.wait(timeout=30)
    finally:
        if process.poll() is None:
            process.kill()
    if killed() == "aturat":
        raise stoppable.Cancelled()
    if killed() == "temps":
        raise Enum4linuxError(f"enum4linux no ha acabat en {RUN_TIMEOUT} s.")
    output = "\n".join(lines)
    result = parse_output(output, host)
    result.update({
        "comanda": display_command(command, password),
        "opcions": options,
        "usuari_auditoria": username,
        "anonim": not username,
        "durada_s": round((datetime.datetime.now().astimezone() - started).total_seconds(), 1),
        "sortida": output,
    })
    result["troballes"] = _finding_list(result)
    result["resum"] = summarize(result)
    return result


def run_range(network, options=None, username="", password="", rid_range=DEFAULT_RID_RANGE,
              on_line=None, on_host=None, cancel=None):
    """Descobreix els equips amb SMB del rang i els enumera un a un. Retorna la llista de resultats.

    on_host(índex, total, ip) s'avisa abans d'enumerar cada equip.
    """
    network = validate_target(network)
    hosts = discover_smb_hosts(network) if is_range(network) else [network]
    if is_range(network) and on_line:
        on_line(f"[*] nmap: {len(hosts)} equip(s) amb el port 139 o 445 obert a {network}: {', '.join(hosts) or 'cap'}")
    results = []
    for index, host in enumerate(hosts, 1):
        if on_host:
            on_host(index, len(hosts), host)
        try:
            results.append(run_enum(host, options, username, password, rid_range, on_line, cancel))
        except Enum4linuxError as exc:
            if on_line:
                on_line(f"[E] {host}: {exc}")
    return hosts, results


def _mask(line, password):
    line = re.sub(r"^(Password \.+ ')(.*)(')$", r"\1********\3", line)
    return line.replace(password, "********") if password else line


# ---------------------------------------------------------------------- #
# Processament de la sortida (text) a dades estructurades
# ---------------------------------------------------------------------- #
SECTIONS = [  # títol de la secció d'enum4linux (començament) i clau interna
    ("Target Information", "objectiu"),
    ("Enumerating Workgroup/Domain", "grup"),
    ("Nbtstat Information", "netbios"),
    ("Session Check", "sessio"),
    ("Getting domain SID", "sid"),
    ("OS information", "so"),
    ("Users on", "usuaris"),
    ("Share Enumeration", "recursos"),
    ("Password Policy Information", "politica"),
    ("Groups on", "grups"),
    ("Getting printer info", "impressores"),
]

POLICY_LABELS = {
    "minimum password length": "Longitud mínima de la contrasenya",
    "password history length": "Historial de contrasenyes",
    "maximum password age": "Antiguitat màxima de la contrasenya",
    "minimum password age": "Antiguitat mínima de la contrasenya",
    "password complexity": "Complexitat de la contrasenya",
    "domain password complex": "Complexitat de la contrasenya",
    "account lockout threshold": "Intents abans de bloquejar el compte",
    "locked account duration": "Durada del bloqueig",
    "reset account lockout counter": "Reinici del comptador de bloqueig",
    "forced log off time": "Desconnexió forçada",
}

ACB_FLAGS = {0x1: "Compte desactivat", 0x200: "La contrasenya no caduca", 0x400: "Compte bloquejat",
             0x4: "No necessita contrasenya"}

_NBT_RE = re.compile(r"^\s+(\S+)\s+<([0-9A-Fa-f]{2})>\s+-\s+(<GROUP>)?\s*\S+\s+<ACTIVE>\s*(.*)$")
_DISPINFO_RE = re.compile(r"index:\s*0x[0-9a-fA-F]+\s+RID:\s*0x([0-9a-fA-F]+)\s+acb:\s*0x([0-9a-fA-F]+)\s+"
                          r"Account:\s*(.+?)\s+Name:\s*(.*?)\s+Desc:\s*(.*)$")
_ENUMUSER_RE = re.compile(r"user:\[([^\]]+)\]\s+rid:\[0x([0-9a-fA-F]+)\]")
_GROUP_RE = re.compile(r"group:\[([^\]]+)\]\s+rid:\[0x([0-9a-fA-F]+)\]")
_MEMBER_RE = re.compile(r"^Group:\s*'?(.+?)'?\s+\(RID:\s*(\d+)\)\s+has member:\s*(.+)$")
_RID_RE = re.compile(r"^(S-1-[\d-]+)-(\d+)\s+(.*?)\\(.+?)\s+\((Local|Domain) (User|Group)\)$")
_SHARE_RE = re.compile(r"^\s+(\S(?:.*?\S)?)\s+(Disk|IPC|Printer)\s*(.*)$")
_MAPPING_RE = re.compile(r"^//[^/\s]+/(.+?)\s+Mapping:\s*(\S+?)\s*Listing:\s*(\S+?)\s*Writing:\s*(\S+)")
_POLICY_RE = re.compile(r"^\s*(?:\[\+\]\s*)?([A-Za-z][A-Za-z ]+?):\s*(.+?)\s*$")


def split_sections(output):
    """Divideix la sortida pels títols d'enum4linux: {clau: [línies]} (les claus repetides s'ajunten)."""
    sections = {"inici": []}
    current = "inici"
    for line in output.splitlines():
        heading = _HEADING_RE.match(line)
        if heading:
            title = heading.group(1)
            current = next((key for prefix, key in SECTIONS if title.startswith(prefix)), title)
            if current == "usuaris" and "RID cycling" in title:
                current = "rid"
            sections.setdefault(current, [])
            continue
        sections.setdefault(current, []).append(line)
    return sections


def parse_output(output, host):
    """Converteix la sortida de text d'enum4linux al format estructurat de SentinelX."""
    sections = split_sections(output)
    text = {key: "\n".join(lines) for key, lines in sections.items()}
    result = {
        "objectiu": host,
        "host": host,
        "ip": _resolve(host),
        "data": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "grup_treball": _search(r"Got domain/workgroup name:\s*(\S+)", text.get("grup", "")),
        "netbios": _parse_netbios(sections.get("netbios", [])),
        "sessio_nulla": None,
        "domini": _parse_domain(text.get("sid", "")),
        "sistema": _parse_os(sections.get("so", [])),
        "usuaris": [],
        "grups": [],
        "recursos": _parse_shares(sections.get("recursos", [])),
        "politica": _parse_policy(sections.get("politica", [])),
        "impressores": _parse_printers(text.get("impressores", "")),
        "rid_cycling": {"sids": [], "usuaris": 0, "grups": 0},
        "errors": [],
    }
    session = text.get("sessio", "")
    if "allows sessions using username" in session:
        result["sessio_nulla"] = True
    elif "doesn't allow session" in session:
        result["sessio_nulla"] = False

    users = {}
    for line in sections.get("usuaris", []):
        match = _DISPINFO_RE.search(line)
        if match:
            rid, acb, account, name, desc = match.groups()
            user = users.setdefault(account, _user(account, int(rid, 16), "querydispinfo"))
            user["nom_complet"] = "" if name == "(null)" else name
            user["descripcio"] = "" if desc.strip() == "(null)" else desc.strip()
            user["atributs"] = [label for flag, label in ACB_FLAGS.items() if int(acb, 16) & flag]
            continue
        match = _ENUMUSER_RE.search(line)
        if match:
            users.setdefault(match.group(1), _user(match.group(1), int(match.group(2), 16), "enumdomusers"))

    groups = {}
    kind = "local"
    for line in sections.get("grups", []):
        if "builtin groups" in line:
            kind = "integrat"
        elif "local groups" in line:
            kind = "local"
        elif "domain groups" in line:
            kind = "domini"
        match = _GROUP_RE.search(line)
        if match:
            groups.setdefault(match.group(1), {"nom": match.group(1), "rid": int(match.group(2), 16), "tipus": kind,
                                               "membres": [], "origen": "enumalsgroups"})
            continue
        match = _MEMBER_RE.match(line.strip())
        if match and "NT_STATUS" not in match.group(3) and "Could" not in match.group(3):
            group = groups.setdefault(match.group(1), {"nom": match.group(1), "rid": int(match.group(2)),
                                                       "tipus": kind, "membres": [], "origen": "net rpc"})
            if match.group(3) not in group["membres"]:
                group["membres"].append(match.group(3).strip())

    for line in sections.get("rid", []):
        sid = _search(r"Enumerating users using SID (S-[\d-]+)", line)
        if sid and sid not in result["rid_cycling"]["sids"]:
            result["rid_cycling"]["sids"].append(sid)
        match = _RID_RE.match(line.strip())
        if not match:
            continue
        base_sid, rid, domain, name, scope, kind_rid = match.groups()
        if kind_rid == "User":
            user = users.setdefault(name, _user(name, int(rid), "RID cycling"))
            user["sid"] = f"{base_sid}-{rid}"
            user["domini"] = domain
            result["rid_cycling"]["usuaris"] += 1
        else:
            group = groups.setdefault(name, {"nom": name, "rid": int(rid), "tipus": "local" if scope == "Local" else
                                             "domini", "membres": [], "origen": "RID cycling"})
            group["sid"] = f"{base_sid}-{rid}"
            result["rid_cycling"]["grups"] += 1

    result["usuaris"] = sorted(users.values(), key=lambda u: u["rid"])
    result["grups"] = sorted(groups.values(), key=lambda g: g["rid"])
    result["errors"] = [line.strip()[4:] for line in output.splitlines() if line.strip().startswith("[E] ")]
    _mark_risks(result)
    return result


def _user(name, rid, source):
    return {"nom": name, "rid": rid, "nom_complet": "", "descripcio": "", "atributs": [], "origen": source}


def _parse_netbios(lines):
    names = []
    mac = ""
    for line in lines:
        match = _NBT_RE.match(line)
        if match:
            name, code, group, desc = match.groups()
            names.append({"nom": name, "codi": code.upper(), "grup": bool(group), "descripcio": desc.strip()})
        elif "MAC Address" in line:
            mac = line.split("=", 1)[-1].strip()
    return {"noms": names, "mac": mac, "error": "" if names else _first(lines, "No reply")}


def _parse_domain(text):
    name = _search(r"Domain Name:\s*(\S+)", text)
    sid = _search(r"Domain Sid:\s*(\S.*)", text)
    if "part of a workgroup" in text:
        kind = "Grup de treball"
    elif "part of a domain" in text:
        kind = "Domini"
    else:
        kind = ""
    return {"nom": name, "sid": sid, "tipus": kind}


def _parse_os(lines):
    info = {"descripcio": "", "versio": "", "plataforma": "", "tipus_servidor": ""}
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("Domain=") and "OS=" in stripped:
            info["descripcio"] = stripped
        key, _, value = stripped.partition(":")
        key = key.strip().lower()
        if key == "os version":
            info["versio"] = value.strip()
        elif key == "platform_id":
            info["plataforma"] = value.strip()
        elif key == "server type":
            info["tipus_servidor"] = value.strip()
        elif re.search(r"\b(Wk|Sv)\b", stripped) and not stripped.startswith("[") and not info["descripcio"]:
            info["descripcio"] = re.sub(r"\s+", " ", stripped)
    return info


def _parse_shares(lines):
    shares = {}
    in_table = False
    for line in lines:
        if re.match(r"^\s+Sharename\s+Type", line):
            in_table = True
            continue
        if in_table:
            if not line.strip():
                in_table = not shares  # la línia en blanc després de les files tanca la taula
                continue
            if re.match(r"^\s*-+\s", line):
                continue
            match = _SHARE_RE.match(line)
            if match:
                name, kind, comment = match.groups()
                shares[name] = {"nom": name, "tipus": kind, "comentari": comment.strip(), "connexio": "N/A",
                                "llistat": "N/A", "escriptura": "N/A"}
                continue
            in_table = False
        match = _MAPPING_RE.match(line.strip())
        if match:
            name, mapping, listing, writing = match.groups()
            share = shares.setdefault(name, {"nom": name, "tipus": "", "comentari": "", "connexio": "N/A",
                                             "llistat": "N/A", "escriptura": "N/A"})
            share.update({"connexio": mapping, "llistat": listing, "escriptura": writing})
    return list(shares.values())


def _parse_policy(lines):
    policy = {}
    for line in lines:
        match = _POLICY_RE.match(line)
        if not match:
            continue
        key, value = match.group(1).strip().lower(), match.group(2).strip()
        label = POLICY_LABELS.get(key)
        if label and label not in policy:
            if key == "domain password complex":
                value = "Enabled" if value == "1" else "Disabled"
            policy[label] = value
    return policy


def _parse_printers(text):
    printers = []
    for match in re.finditer(r"name:\[([^\]]*)\]\s*description:\[([^\]]*)\]", text):
        printers.append({"nom": match.group(1), "descripcio": match.group(2)})
    return printers


def _search(pattern, text):
    match = re.search(pattern, text or "")
    return match.group(1).strip() if match else ""


def _first(lines, needle):
    return next((line.strip() for line in lines if needle in line), "")


def _resolve(host):
    try:
        return socket.gethostbyname(host)
    except OSError:
        return host


# ---------------------------------------------------------------------- #
# Informació sensible o explotable
# ---------------------------------------------------------------------- #
def _mark_risks(result):
    """Marca cada element amb un nivell de risc («risc») i el motiu, perquè la interfície el ressalti."""
    for share in result["recursos"]:
        share["risc"], share["motiu"] = BAIX, ""
        if share["tipus"] == "IPC" or share["nom"].upper() == "IPC$":
            continue
        if share["escriptura"] == "OK":
            share["risc"], share["motiu"] = ALT, "Es pot escriure sense autorització."
        elif share["llistat"] == "OK":
            share["risc"], share["motiu"] = ALT, "Es pot llegir el contingut."
        elif share["connexio"] == "OK":
            share["risc"], share["motiu"] = MITJA, "Accepta la connexió, però no deixa llistar."
        elif re.match(r"^(ADMIN|[A-Z])\$$", share["nom"].upper()):
            share["risc"], share["motiu"] = MITJA, "Recurs administratiu visible."
    for user in result["usuaris"]:
        reasons = []
        if user["nom"].lower() in ("administrator", "administrador", "admin", "root", "guest", "invitado", "convidat"):
            reasons.append("Compte privilegiat o de convidat.")
        if "No necessita contrasenya" in user["atributs"]:
            reasons.append("No necessita contrasenya.")
        if user["descripcio"] and re.search(r"pass|contra|clau|pwd", user["descripcio"], re.I):
            reasons.append("La descripció sembla contenir una contrasenya.")
        user["risc"] = ALT if len(reasons) > 1 or "No necessita contrasenya." in reasons else MITJA if reasons else BAIX
        user["motiu"] = " ".join(reasons)
    for group in result["grups"]:
        privileged = re.search(r"admin|domain admins|enterprise|backup operators|sudo", group["nom"], re.I)
        group["risc"] = MITJA if privileged and group["membres"] else BAIX
        group["motiu"] = "Grup privilegiat amb membres coneguts." if group["risc"] == MITJA else ""
    result["politica_febleses"] = policy_weaknesses(result["politica"])


def policy_weaknesses(policy):
    """Febleses de la política de contrasenyes: llista de (camp, motiu)."""
    weaknesses = []
    length = policy.get("Longitud mínima de la contrasenya", "")
    if length.isdigit() and int(length) < 8:
        weaknesses.append(("Longitud mínima de la contrasenya", f"Només {length} caràcters (mínim recomanat: 8 o més)."))
    if policy.get("Complexitat de la contrasenya", "").lower() == "disabled":
        weaknesses.append(("Complexitat de la contrasenya", "Desactivada: s'accepten contrasenyes simples."))
    threshold = policy.get("Intents abans de bloquejar el compte", "")
    if threshold.lower() in ("none", "0"):
        weaknesses.append(("Intents abans de bloquejar el compte",
                           "Sense bloqueig: permet atacs de força bruta sense límit."))
    return weaknesses


def _finding_list(result):
    """Troballes en forma de diccionari (es desen al JSON i es mostren a la pestanya)."""
    items = []
    anonymous = result.get("anonim", True)
    if anonymous and result["sessio_nulla"]:
        items.append({"risc": ALT, "titol": "Sessió nul·la permesa",
                      "detall": "El servidor accepta connexions SMB sense usuari ni contrasenya."})
    if anonymous and result["usuaris"]:
        how = " (RID cycling)" if result["rid_cycling"]["usuaris"] else ""
        items.append({"risc": MITJA, "titol": f"Usuaris enumerables sense autenticació{how}",
                      "detall": f"{len(result['usuaris'])} usuari(s): "
                                + ", ".join(u["nom"] for u in result["usuaris"][:15])
                                + ("..." if len(result["usuaris"]) > 15 else "")})
    for share in result["recursos"]:
        if share["risc"] == ALT:
            items.append({"risc": ALT, "titol": f"Recurs //{result['ip']}/{share['nom']} accessible",
                          "detall": share["motiu"] + (" Sense autenticació." if anonymous else "")})
    for field, reason in result["politica_febleses"]:
        items.append({"risc": MITJA, "titol": f"Política de contrasenyes: {field.lower()}", "detall": reason})
    for user in result["usuaris"]:
        if user["risc"] == ALT:
            items.append({"risc": ALT, "titol": f"Usuari {user['nom']}", "detall": user["motiu"]})
    return items


def summarize(result):
    return {
        "usuaris": len(result["usuaris"]),
        "grups": len(result["grups"]),
        "recursos": len(result["recursos"]),
        "recursos_accessibles": sum(1 for s in result["recursos"] if s["risc"] == ALT),
        "explotables": sum(1 for t in result["troballes"] if t["risc"] == ALT),
        "sensibles": sum(1 for t in result["troballes"] if t["risc"] == MITJA),
    }


# ---------------------------------------------------------------------- #
# Troballes per a l'auditoria (Tauler, informes i expedients)
# ---------------------------------------------------------------------- #
def findings(result):
    """Troballes de l'enumeració com a Vulnerability, per afegir-les al servei SMB de l'equip."""
    vulnerabilities = []
    severities = {ALT: Severity.HIGH, MITJA: Severity.MEDIUM}
    for item in result.get("troballes", []):
        title = item["titol"]
        if title.startswith("Sessió nul·la"):
            recommendation = ("Samba: «restrict anonymous = 2» i «map to guest = Never» a smb.conf. Windows: "
                              "RestrictAnonymous = 1 i «Restringir l'accés anònim a canonades i recursos».")
            reference = SAMBA_HARDENING_URL
        elif title.startswith("Usuaris"):
            recommendation = "Bloquejar les consultes anònimes a SAMR i LSA (RestrictAnonymous / restrict anonymous)."
            reference = WINDOWS_NULL_SESSION_URL
        elif title.startswith("Recurs"):
            recommendation = "Treure l'accés de convidat al recurs (guest ok = no) i limitar-lo als usuaris que el necessiten."
            reference = SAMBA_HARDENING_URL
        elif title.startswith("Política"):
            recommendation = "Exigir contrasenyes de 8 caràcters o més, complexitat i bloqueig després de 5 intents."
            reference = WINDOWS_NULL_SESSION_URL
        else:
            recommendation = "Revisar el compte: desactivar-lo si no cal o canviar-ne la contrasenya."
            reference = WINDOWS_NULL_SESSION_URL
        severity = Severity.CRITICAL if "escriure" in item["detall"] else severities[item["risc"]]
        vulnerabilities.append(Vulnerability(
            cve_id="N/A", description=f"SMB (enum4linux): {title}. {item['detall']}", severity=severity,
            cvss_score=None, reference_url=reference, recommendation=recommendation,
        ))
    return vulnerabilities


# ---------------------------------------------------------------------- #
# Historial de l'script de terminal (sessió de SentinelX en JSON)
# ---------------------------------------------------------------------- #
def history_path():
    """Sessió on l'script enumeracio_smb.py desa les enumeracions (Informes > Carregar Sessió)."""
    if sys.platform.startswith("win"):
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
        return os.path.join(base, "SentinelX", "enumeracions_smb.json")
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "sentinelx", "enumeracions_smb.json")


def load_history():
    from core.models import AuditSession
    from core.session_io import load_session

    try:
        return load_session(history_path())
    except (OSError, ValueError):
        return AuditSession()


def save_to_history(results):
    """Afegeix els resultats a l'historial (substitueixen els anteriors del mateix equip). Retorna el fitxer."""
    from core.app_state import AppState
    from core.session_io import save_session

    state = AppState()
    state.load_session(load_history())
    for result in results:
        state.add_smb_enum(result)
        state.session.target = state.session.target or result["host"]
    path = history_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    return save_session(state.session, path)


# ---------------------------------------------------------------------- #
# Vista jeràrquica (terminal)
# ---------------------------------------------------------------------- #
def tree_lines(result):
    """Resultats en forma d'arbre per a l'script de terminal. Els elements de risc porten [!]."""
    def mark(item):
        return {ALT: "[!!] ", MITJA: "[!] "}.get(item.get("risc"), "")

    domain = result["domini"]
    system = result["sistema"]
    session = {True: "permesa", False: "no permesa", None: "desconeguda"}[result["sessio_nulla"]]
    lines = [f"ENUMERACIÓ SMB | {result['objectiu']} | {result['data'][:16].replace('T', ' ')}",
             f"├─ Grup de treball / domini: {result['grup_treball'] or domain['nom'] or 'desconegut'}"
             + (f" ({domain['tipus']})" if domain["tipus"] else ""),
             f"├─ Sessió nul·la: {session}",
             f"├─ Sistema: {system['descripcio'] or 'desconegut'}"
             + (f" | versió {system['versio']}" if system["versio"] else "")]
    sections = [
        ("Recursos compartits", [(mark(s), f"{s['nom']} ({s['tipus']})",
                                  f"connexió {s['connexio']}, llistat {s['llistat']}, escriptura {s['escriptura']}"
                                  + (f" | {s['motiu']}" if s["motiu"] else ""))
                                 for s in result["recursos"]]),
        ("Usuaris", [(mark(u), f"{u['nom']} (RID {u['rid']})",
                      " | ".join(filter(None, [u["nom_complet"], u["descripcio"], ", ".join(u["atributs"]),
                                               u["motiu"]])))
                     for u in result["usuaris"]]),
        ("Grups", [(mark(g), f"{g['nom']} (RID {g['rid']}, {g['tipus']})",
                    ", ".join(g["membres"]) or "") for g in result["grups"]]),
        ("Política de contrasenyes", [("[!] " if any(k == f for f, _ in result["politica_febleses"]) else "", k, v)
                                      for k, v in result["politica"].items()]),
    ]
    for title, items in sections:
        lines.append(f"├─ {title} ({len(items)})")
        if not items:
            lines.append("│  └─ Sense dades.")
        for index, (prefix, name, detail) in enumerate(items):
            branch = "└─" if index == len(items) - 1 else "├─"
            lines.append(f"│  {branch} {prefix}{name}" + (f": {detail}" if detail else ""))
    troballes = result["troballes"]
    lines.append(f"├─ Informació sensible o explotable ({len(troballes)})")
    for index, item in enumerate(troballes):
        branch = "└─" if index == len(troballes) - 1 else "├─"
        lines.append(f"│  {branch} {'[!!]' if item['risc'] == ALT else '[!]'} {item['titol']}: {item['detall']}")
    summary = result["resum"]
    lines.append(f"└─ Resum: {summary['usuaris']} usuari(s), {summary['grups']} grup(s), {summary['recursos']} "
                 f"recurs(os) ({summary['recursos_accessibles']} accessible(s)), {summary['explotables']} "
                 f"explotable(s), {summary['sensibles']} sensible(s)")
    return lines
