"""Correlació de serveis detectats amb vulnerabilitats conegudes (CVE).

Combina dues fonts:
  1. Un diccionari local de signatures (data/cve_signatures.json) amb
     coincidència simplificada per producte/prefix de versió — funciona
     sense connexió a Internet.
  2. (Opcional) La API pública de la NVD (National Vulnerability Database)
     per obtenir CVEs addicionals mitjançant cerca per paraula clau.

Per a cada vulnerabilitat detectada es comprova, a més, si hi ha exploits
públics coneguts (Exploit-DB via `searchsploit`), per destacar-la com a
risc crític quan n'hi hagi.

Nota: la correlació per versió és una simplificació amb finalitats
docents; no substitueix un escàner CPE/CVE professional complet.
"""
import collections
import json
import re
import time

import requests

from core.exploit_intel import ExploitIntelligence
from core.models import CONFIRMED, POSSIBLE, PROBABLE, Severity, Vulnerability
from utils.resources import resource_path

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
# Les distribucions corregeixen errors sense canviar el número de versió (backports)
_BACKPORT_RE = re.compile(r"ubuntu|debian|deb\d|\bel\d|centos|red ?hat|rhel|fedora|suse", re.IGNORECASE)

SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}

RISKY_PROTOCOLS = {
    "telnet": "El servei Telnet transmet credencials i dades en text pla, sense cap tipus de xifrat.",
    "ftp": "El protocol FTP tradicional transmet credencials d'accés en text pla per la xarxa.",
    "rsh": "El servei rsh (remote shell) no xifra ni l'autenticació ni la comunicació.",
    "tftp": "TFTP no requereix autenticació i pot exposar fitxers de configuració del sistema.",
}

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_TIMEOUT = 20
# Sense clau, la NVD admet 5 consultes cada 30 s; si se'n fan més, respon 429
NVD_WINDOW_S = 30
NVD_MAX_REQUESTS = 5
NVD_MAX_RESULTS = 5  # per servei, després de descartar els CVE d'altres versions


def version_interval(text):
    """Versions que pot voler dir un número: «2.4.66» → [2.4.66, 2.4.67), «4» → [4, 5).

    Retorna (des_de, fins_a, precisa) amb tuples de 4 xifres, o None si no hi ha cap número.
    """
    token = (text or "").split()[0] if (text or "").strip() else ""
    parts = [int(p) for p in re.findall(r"\d+", token)[:4]]
    if not parts:
        return None
    pad = lambda xs: tuple(xs + [0] * (4 - len(xs)))  # noqa: E731
    return pad(parts), pad(parts[:-1] + [parts[-1] + 1]), len(parts) >= 2 and "x" not in token.lower()


def nvd_affects(item, product, version):
    """Si la versió detectada és dins de les versions afectades segons la NVD.

    None quan la NVD encara no indica les versions del producte (CVE sense analitzar).
    """
    detected = version_interval(version)
    if detected is None:
        return None
    lo, hi, precise = detected
    words = (product or "").lower()
    relevant = False
    for config in item.get("cve", {}).get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                fields = match.get("criteria", "").split(":")
                if not match.get("vulnerable") or len(fields) < 7:
                    continue
                # Només els CPE del mateix producte (no els dels sistemes operatius que l'inclouen)
                if not any(len(t) >= 4 and t in words for t in re.split(r"[_\-]", f"{fields[3]}_{fields[4]}")):
                    continue
                relevant = True
                if fields[5] not in ("*", "-", ""):
                    exact = version_interval(fields[5] + (fields[6] if fields[6] not in ("*", "-") else ""))
                    if exact and lo < exact[1] and exact[0] < hi:
                        return True
                    continue
                bounds = {k: version_interval(match[k])[0] for k in (
                    "versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
                    if version_interval(match.get(k))}
                if "versionStartIncluding" in bounds and not hi > bounds["versionStartIncluding"]:
                    continue
                if "versionStartExcluding" in bounds and not (
                        lo > bounds["versionStartExcluding"] or (not precise and hi > bounds["versionStartExcluding"])):
                    continue
                if "versionEndIncluding" in bounds and not lo <= bounds["versionEndIncluding"]:
                    continue
                if "versionEndExcluding" in bounds and not lo < bounds["versionEndExcluding"]:
                    continue
                return True
    return False if relevant else None


def nvd_params(product, version, cpe=""):
    """Consulta a la NVD: (etiqueta, paràmetres).

    Amb el CPE que detecta nmap («cpe:/a:openbsd:openssh:9.6p1») es demanen els CVE del producte en
    la branca de la versió (9.6 fins a 9.7), segons les versions afectades de la NVD. Sense CPE, cerca per
    paraules: només troba els CVE que esmenten la versió al text.
    """
    parts = cpe.split(":") if cpe.startswith("cpe:/") else []
    detected = version_interval(version)
    if len(parts) >= 4 and detected:
        branch = list(detected[0][:2] if detected[2] else detected[0][:1])
        start = ".".join(map(str, branch))
        end = ".".join(map(str, branch[:-1] + [branch[-1] + 1]))
        match = f"cpe:2.3:{parts[1][-1]}:{parts[2]}:{parts[3]}"
        return f"{parts[3]} {start}", {"virtualMatchString": match, "versionStart": start, "versionStartType": "including",
                                       "versionEnd": end, "versionEndType": "excluding", "resultsPerPage": 200}
    query = f"{product} {version.split()[0] if version.strip() else ''}".strip()  # sense «Ubuntu 3ubuntu13.20»
    return query, {"keywordSearch": query, "resultsPerPage": 20}


def version_confidence(product, version, in_range=True):
    """PROBABLE si la versió és precisa i no és d'un paquet de distribució; si no, POSSIBLE."""
    detected = version_interval(version)
    if not in_range or detected is None or not detected[2] or _BACKPORT_RE.search(f"{product} {version}"):
        return POSSIBLE
    return PROBABLE


class VulnerabilityCorrelator:
    def __init__(self, use_online=True, cancel=None):
        self.use_online = use_online
        self.cancel = cancel  # Event de core.cancel: deixa d'esperar la NVD si s'atura l'anàlisi
        self.local_db = self._load_local_db()
        self.exploit_intel = ExploitIntelligence()
        self._nvd_cache = {}  # «producte versió» -> elements de la NVD (molts equips tenen el mateix servei)
        self._nvd_calls = collections.deque()

    @staticmethod
    def _load_local_db():
        path = resource_path("data/cve_signatures.json")
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

    def is_local_text(self, vuln):
        """Les descripcions del diccionari local i dels protocols de risc ja són en català."""
        return vuln.cve_id == "N/A" or any(entry.get("cve_id") == vuln.cve_id for entry in self.local_db)

    def correlate_service(self, service, on_log=None):
        findings = []
        product = (service.product or service.service_name or "").lower()
        version = (service.version or "").lower()

        findings.extend(self._match_local_db(product, version))

        if service.service_name and service.service_name.lower() in RISKY_PROTOCOLS:
            findings.append(
                Vulnerability(
                    cve_id="N/A",
                    description=RISKY_PROTOCOLS[service.service_name.lower()],
                    severity=Severity.LOW,
                    cvss_score=None,
                    reference_url="",
                    exploit_available=False,
                    exploit_source="",
                    recommendation="Substituir per una alternativa xifrada del protocol (SSH, SFTP, HTTPS, etc.).",
                    confidence=CONFIRMED,
                )
            )

        # Sense versió, la cerca per paraula clau a la NVD (p. ex. només «ssh») retorna CVE de qualsevol
        # època que no tenen res a veure amb el servei; com al diccionari local, cal conèixer la versió.
        if self.use_online and product and version:
            known = {v.cve_id for v in findings}  # el diccionari local té prioritat (text en català)
            findings.extend(v for v in self._query_nvd(product, version, on_log, service.cpe) if v.cve_id not in known)

        if self.exploit_intel.is_available():
            for vuln in findings:
                if vuln.exploit_available or vuln.cve_id == "N/A":
                    continue
                results = self.exploit_intel.search_cve(vuln.cve_id)
                if results:
                    vuln.exploit_available = True
                    vuln.exploit_source = f"Exploit-DB (searchsploit): {results[0]['title']}"

        return findings

    def _match_local_db(self, product, version):
        findings = []
        if not product:
            return findings
        for entry in self.local_db:
            if not any(p in product for p in entry.get("product_match", [])):
                continue
            if not version:
                continue
            match_type = entry.get("match_type", "prefix")
            if match_type == "prefix":
                if not version.startswith(entry.get("version_match", "")):
                    continue
            elif match_type == "prefix_list":
                if not any(version.startswith(p) for p in entry.get("version_prefixes", [])):
                    continue
            else:
                continue
            findings.append(
                Vulnerability(
                    cve_id=entry["cve_id"],
                    description=entry["description"],
                    severity=SEVERITY_MAP.get(entry["severity"], Severity.MEDIUM),
                    cvss_score=entry.get("cvss_score"),
                    reference_url=entry.get("reference_url", ""),
                    exploit_available=entry.get("exploit_available", False),
                    exploit_source=entry.get("exploit_source", ""),
                    recommendation=entry.get("recommendation", ""),
                    confidence=version_confidence(product, version),
                )
            )
        return findings

    def _query_nvd(self, product, version, on_log=None, cpe=""):
        query, params = nvd_params(product, version, cpe)
        if query not in self._nvd_cache:
            # També es desa el resultat buit d'un error: no es torna a esperar per al mateix servei
            self._nvd_cache[query] = self._fetch_nvd(query, params, on_log)
        words = f"{product} {' '.join(cpe.split(':')[2:4])}"  # els noms del CPE (p. ex. «http_server»)
        result, discarded = [], 0
        for item in self._nvd_cache[query]:
            affects = nvd_affects(item, words, version)
            if affects is False:
                discarded += 1
                continue
            vuln = self._vulnerability_from_nvd_item(item)
            vuln.confidence = version_confidence(product, version, affects is True)
            result.append(vuln)
        result.sort(key=lambda v: (v.confidence != PROBABLE, -(v.cvss_score or 0)))
        if discarded and on_log:
            on_log(f"NVD: {discarded} CVE descartat(s) per a «{query}»: no afecten aquesta versió.")
        return result[:NVD_MAX_RESULTS]

    def _fetch_nvd(self, query, params, on_log):
        for attempt in range(2):
            self._wait_nvd_turn(on_log)
            if self.cancel is not None and self.cancel.is_set():
                return []
            try:
                response = requests.get(NVD_API_URL, params=params, timeout=NVD_TIMEOUT)
            except requests.RequestException as exc:
                problem = f"no respon ({exc.__class__.__name__})"
            else:
                if response.status_code == 200:
                    try:
                        return response.json().get("vulnerabilities", [])
                    except ValueError:
                        problem = "ha retornat una resposta no vàlida"
                else:
                    problem = f"ha respost amb l'estat {response.status_code}"
            if attempt == 0 and on_log:
                on_log(f"[AVÍS] La NVD {problem} per a «{query}»: es torna a provar.")
        if on_log:
            on_log(f"[AVÍS] La NVD {problem} per a «{query}»: només es fa servir el diccionari local.")
        return []

    def _wait_nvd_turn(self, on_log):
        """Respecta el límit de la NVD sense clau (5 consultes cada 30 s)."""
        now = time.monotonic()
        while self._nvd_calls and now - self._nvd_calls[0] > NVD_WINDOW_S:
            self._nvd_calls.popleft()
        if len(self._nvd_calls) >= NVD_MAX_REQUESTS:
            wait = NVD_WINDOW_S - (now - self._nvd_calls[0]) + 0.5
            if on_log:
                on_log(f"Esperant {wait:.0f} s pel límit de consultes de la NVD...")
            end = now + wait
            while time.monotonic() < end and not (self.cancel is not None and self.cancel.is_set()):
                time.sleep(0.3)
        self._nvd_calls.append(time.monotonic())

    @staticmethod
    def _vulnerability_from_nvd_item(item):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        # La NVD també publica moltes descripcions en castellà: es fan servir abans que l'anglès
        # (si l'assistent d'IA està configurat, la pestanya les tradueix després al català).
        descriptions = {d.get("lang"): d.get("value", "") for d in cve.get("descriptions", [])}
        description = descriptions.get("es") or descriptions.get("en") or ""
        cvss_score, severity = VulnerabilityCorrelator._extract_cvss(cve.get("metrics", {}))
        references = cve.get("references", [])
        ref_url = references[0]["url"] if references else f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        return Vulnerability(
            cve_id=cve_id,
            description=description or "Sense descripció disponible.",
            severity=severity,
            cvss_score=cvss_score,
            reference_url=ref_url,
            exploit_available=False,
            exploit_source="",
            recommendation="Revisar l'assessorament oficial del fabricant i aplicar el pedaç més recent disponible.",
        )

    @staticmethod
    def vulnerability_from_nse_finding(finding):
        """Converteix un resultat d'un script NSE (--script vuln) en una Vulnerability.

        Els scripts de vulnerabilitats de nmap confirmen activament la troballa
        (a diferència de la correlació passiva per versió), per la qual cosa es
        classifiquen amb gravetat Alta per defecte llevat que s'hi identifiqui
        un CVE concret dins la sortida del script.
        """
        output = finding.get("output", "")
        match = _CVE_RE.search(output)
        cve_id = match.group(0).upper() if match else f"NSE:{finding.get('script_id', 'desconegut')}"
        script_id = finding.get("script_id", "")
        detail = " ".join(line.strip(" |_") for line in output.splitlines() if line.strip(" |_"))
        return Vulnerability(
            cve_id=cve_id,
            description=f"Confirmada activament per l'script NSE «{script_id or 'desconegut'}» de nmap. "
                        f"Sortida de l'script: {detail[:520]}",
            severity=Severity.HIGH,
            cvss_score=None,
            reference_url=f"https://nmap.org/nsedoc/scripts/{script_id}.html" if script_id else "",
            exploit_available=False,
            exploit_source="",
            recommendation=(
                "Troballa confirmada activament per un script NSE de nmap: verificar "
                "manualment i aplicar el pedaç o la mitigació corresponent com més aviat millor."
            ),
            confidence=CONFIRMED,
        )

    @staticmethod
    def _extract_cvss(metrics):
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                metric = metrics[key][0]
                cvss_data = metric.get("cvssData", {})
                score = cvss_data.get("baseScore")
                severity_str = metric.get("baseSeverity", cvss_data.get("baseSeverity", "MEDIUM"))
                return score, SEVERITY_MAP.get(severity_str, Severity.MEDIUM)
        return None, Severity.MEDIUM
