# SentinelX Audit Suite

**Argos Cyber Defense** — Suite d'auditoria de seguretat informàtica amb interfície gràfica.

Projecte Intermodular — 2n curs, Cicle Formatiu de Grau Superior d'Administració de Sistemes
Informàtics en Xarxa (ASIX).

Equip de desenvolupament:
- Razvan-Andrei Nastasa Ghitau
- Lluc Sarrà Masdeu
- Mouhammed Oualy

> **Avís legal i ètic:** aquesta eina ha d'utilitzar-se exclusivament sobre xarxes i sistemes
> per als quals es disposi d'autorització expressa i per escrit (laboratori propi, entorn de
> pràctiques o auditoria contractada). L'ús no autoritzat sobre sistemes de tercers pot
> constituir un delicte.

> **Vols posar-lo en marxa ràpidament?** Consulta [QUICKSTART.md](QUICKSTART.md) o el
> [manual d'ús](https://argoscyberdefense.tech/sentinelx/manual/), amb captures de cada pestanya i
> resolució de problemes.

---

## 1. Descripció

SentinelX Audit Suite és una aplicació d'escriptori (GUI amb CustomTkinter) que permet
realitzar auditories tècniques completes:

0. **Tauler (Dashboard)** — pestanya d'inici amb l'estat de l'auditoria d'un cop d'ull (equips,
   ports oberts, troballes per gravetat), la vista **"Què cal arreglar primer?"** (troballes
   ordenades per risc), l'interruptor de **Mode Segur** (activat per defecte: les accions més
   intrusives demanen confirmació explícita), una guia de primers passos i accés directe a la
   resta de mòduls.
1. **Reconeixement passiu (Shodan)** — abans dels escanejos actius, consulta a l'API de Shodan què
   se sap de l'objectiu a Internet: noms de domini, ports oberts i producte i versió de cada
   servei (banner grabbing), i cerca d'equips per servei o producte. No envia cap paquet a la
   xarxa auditada. Els resultats es poden afegir a l'auditoria (vegeu l'apartat 8).
   La pestanya **OSINT** cerca amb **The Harvester** correus, subdominis i IP públiques d'un domini
   (vegeu l'apartat 9).
2. **Auditoria de Xarxa Avançada** — escaneig amb Nmap per modalitats (python-nmap): descobriment
   d'hosts actius (`-sn`), ports oberts, serveis i versions (`-sV`, i SO amb `-O`) i vulnerabilitats
   conegudes amb els scripts NSE (`--script vuln`, inclòs `vulners`), amb control sobre l'abast de l'escaneig
   (ports habituals, tots els ports `-p-`, ports personalitzats, i escaneig UDP `-sU`), i traçat
   de rutes (`traceroute`/`tracepath`). Doble clic sobre un equip detectat copia la seva IP al
   camp d'objectiu. La pestanya **Auditoria SSH** analitza la configuració d'un servidor SSH amb
   `ssh-audit` (vegeu l'apartat 12), i la pestanya **Enumeració SMB** enumera equips Windows i Samba
   amb `enum4linux` (vegeu l'apartat 13).
3. **Auditoria de Sistema Local** — interfícies, connexions actives, processos, usuaris i estat
   del tallafocs (`ufw`), mitjançant `psutil`; i una pestanya de **Reforçament (Hardening)** que
   detecta actualitzacions pendents, binaris amb bit SUID/SGID, comptes addicionals amb
   privilegis de root (UID 0) i comptes sense contrasenya.
4. **Correlació de Vulnerabilitats i CVE** — dos mètodes complementaris:
   - **Anàlisi passiu**: creua els serveis/versions detectats amb un diccionari local de CVEs
     conegudes i, opcionalment, amb la API pública de la NVD, incloent la comprovació d'exploits
     públics coneguts via `searchsploit` (Exploit-DB).
   - **Escaneig actiu**: executa els scripts de vulnerabilitats de nmap (NSE, `--script vuln`)
     directament contra un objectiu, que confirmen la troballa interactuant amb el servei real.
   La taula de resultats es pot filtrar en temps real per IP, servei, CVE, gravetat o text lliure.
5. **Informes al portal** — el botó **Sincronitza amb el portal** de la capçalera desa l'auditoria a
   l'expedient amb l'informe tècnic en PDF (resum executiu, matriu de troballes, reforçament i pla de
   millora) i l'**informe senzill per a l'empresa** redactat amb l'assistent d'IA (vegeu l'apartat 10).
6. **Avisos per Telegram** — resum de cada auditoria als xats autoritzats de l'equip i ordres del bot
   (vegeu l'apartat 14).
7. **Expedients i portal de clients** — inici de sessió amb l'usuari administrador de la web,
   expedients de cada client, **reauditories** comparades amb l'auditoria anterior (resoltes,
   noves i pendents), desament automàtic a l'expedient i publicació a l'Àrea de clients de
   [argoscyberdefense.tech](https://argoscyberdefense.tech). Inclou un mode fitxer per quan l'equip
   no pot connectar amb el portal (vegeu l'apartat 7).
8. **Actualitzacions** — avisa quan hi ha una versió nova publicada a GitHub.

Totes les operacions pesades s'executen en fils independents (threading) perquè la interfície
no es bloquegi, amb una consola de logs en temps real i indicadors de progrés visuals. Mentre n'hi ha
alguna en curs, el botó **Atura** de la capçalera l'atura. Amb doble clic en un equip d'Auditoria de
Xarxa, la seva IP passa a ser l'**equip de treball** de les pestanyes de xarxa, SSH, SMB i NSE.

## 2. Requisits previs (Linux/Ubuntu)

### Paquet .deb (recomanat)

Cada [release](https://github.com/razvan-ng/argos-cyber-defense/releases/latest) inclou
`sentinelx_<versió>_amd64.deb` (Ubuntu 24.04 o posterior, amd64), que porta el seu propi Python amb
totes les llibreries, enum4linux, polenum i theHarvester. nmap, Samba, traceroute i ufw s'instal·len
com a dependències:

```bash
sudo apt install ./sentinelx_amd64.deb   # o doble clic: Centre d'aplicacions d'Ubuntu
sentinelx                                 # també al menú d'aplicacions
```

En obrir-lo, SentinelX comprova si hi ha una versió nova i la instal·la (demana la contrasenya
d'administrador). Exploit-DB s'instal·la i s'actualitza des de la finestra de comprovació d'eines
o des de Quant a / Crèdits. Per desinstal·lar-lo: `sudo apt remove sentinelx`. El paquet es genera
amb [`packaging/build-deb.sh`](../packaging/build-deb.sh).

### Des del .zip: script automàtic

Per a Ubuntu 24.04 LTS / 26.04 LTS, el projecte inclou [install_dependencies.sh](install_dependencies.sh),
que instal·la totes les eines de sistema, crea l'entorn virtual de Python i hi instal·la totes
les dependències en un sol pas. El script no s'atura a la primera errada: prova cada component
per separat, i mostra al final un resum exacte de què ha funcionat i què no (amb el motiu concret
i un fitxer de log complet per a diagnòstic):

```bash
chmod +x install_dependencies.sh
./install_dependencies.sh
```

Si acaba amb codi de sortida `0`, tots els components obligatoris estan instal·lats i verificats
i ja es pot executar `source venv/bin/activate && python main.py`. Si algun component obligatori
falla, el resum indica exactament quin i per què (i el log complet, línia per línia, de la comanda
que ha fallat).

### Opció manual

- Python 3.10 o superior.
- Eines natives del sistema (l'aplicació les comprova automàticament en iniciar-se i mostra
  un avís si en falta alguna):

```bash
sudo apt update
sudo apt install -y nmap traceroute iputils-ping iproute2 net-tools
```

Opcionalment, per habilitar la cerca d'exploits públics coneguts i la comprovació del
tallafocs:

```bash
sudo apt install -y exploitdb ufw
```

> **`exploitdb` és opcional.** SentinelX funciona perfectament sense aquest paquet: només
> s'omet l'enriquiment addicional "exploit conegut" a la pestanya de Vulnerabilitats (la
> correlació de CVE via diccionari local i la consulta a la NVD API continuen funcionant amb
> normalitat). La manera més senzilla d'instal·lar-lo és el botó **Instal·la Exploit-DB** de la
> finestra de comprovació d'eines (o de Quant a / Crèdits), que el descarrega a la carpeta de
> l'usuari sense `sudo`. Si `sudo apt install exploitdb` falla amb `Unable to locate package`, sol ser
> perquè el component `universe` del repositori no està habilitat o la versió d'Ubuntu és
> antiga. Alternatives manuals:
>
> ```bash
> # 1) Habilitar el repositori universe i tornar-ho a intentar
> sudo add-apt-repository universe
> sudo apt update
> sudo apt install -y exploitdb
>
> # 2) Si segueix sense trobar-se, instal·lació manual (mètode oficial del projecte)
> sudo git clone https://gitlab.com/exploit-database/exploitdb.git /opt/exploitdb
> sudo ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit
> sudo ln -sf /opt/exploitdb/searchsploit_rc /usr/local/bin/.searchsploit_rc 2>/dev/null || true
> ```
>
> Després de qualsevol de les dues opcions, comprova amb `searchsploit -h` que l'ordre
> respon correctament; SentinelX el detectarà automàticament al següent inici (health check).

> **Nota sobre privilegis:** la detecció de sistema operatiu (`-O`), l'escaneig UDP, l'escaneig NSE
> amb *Usar sudo* i la comprovació del tallafocs (`ufw status`) requereixen privilegis d'administrador.
> No cal obrir l'aplicació amb `sudo`: aquestes opcions demanen la contrasenya al terminal o, si
> SentinelX s'ha obert des del menú d'aplicacions, amb una finestra (`utils/askpass.py`).

## 3. Instal·lació i execució des del codi font

```bash
# 1. Clonar/copiar el projecte i situar-se al directori arrel
cd sentinelx-audit-suite

# 2. Crear i activar un entorn virtual
python3 -m venv venv
source venv/bin/activate

# 3. Instal·lar les dependències de Python
pip install -r requirements.txt

# 4. Executar l'aplicació
python main.py
```

## 4. Estructura del projecte

```
sentinelx/
├── main.py                     # Punt d'entrada
├── shodan_recon.py             # Reconeixement passiu des del terminal (Shodan i The Harvester)
├── escaneig.py                 # Escaneig amb Nmap per modalitats des del terminal
├── auditoria_ssh.py            # Auditoria SSH amb ssh-audit des del terminal
├── enumeracio_smb.py           # Enumeració SMB/NetBIOS amb enum4linux des del terminal
├── requirements.txt
├── install_dependencies.sh     # Instal·lador automàtic (Ubuntu 24.04/26.04)
├── QUICKSTART.md                # Guia d'inici ràpid (5-6 passos)
├── data/
│   ├── cve_signatures.json     # Diccionari local de signatures CVE
│   ├── certs/                   # Certificats intermedis de Let's Encrypt (vegeu core/tls.py)
│   └── branding.json            # Configuració de marca (nom, empresa, colors...)
├── core/                       # Lògica de negoci (sense dependències de GUI)
│   ├── models.py                # Dataclasses: HostResult, ServiceInfo, Vulnerability...
│   ├── app_state.py              # Estat compartit de la sessió, Mode Segur, prioritats
│   ├── branding.py                # Càrrega de la configuració de marca (data/branding.json)
│   ├── dependency_check.py       # Health check d'eines externes
│   ├── nmap_modes.py             # Escaneig amb Nmap per modalitats (python-nmap)
│   ├── ssh_audit.py              # Auditoria de servidors SSH (ssh-audit)
│   ├── enum4linux.py             # Enumeració SMB/NetBIOS d'equips Windows i Samba (enum4linux)
│   ├── network_scanner.py        # Escaneig NSE en directe de la pestanya de Vulnerabilitats
│   ├── traceroute_tool.py        # Traçat de rutes
│   ├── system_audit.py           # Auditoria de host local (psutil, ufw) i reforçament
│   ├── vuln_correlator.py        # Correlació CVE (local + NVD API + NSE)
│   ├── exploit_intel.py          # Consulta d'exploits coneguts (searchsploit)
│   ├── exploitdb.py              # Instal·lació i actualització d'Exploit-DB des de l'aplicació
│   ├── shodan_intel.py           # Reconeixement passiu amb l'API de Shodan
│   ├── harvester.py              # Cerca OSINT amb The Harvester (comanda i subprocess)
│   ├── ai_assistant.py           # Assistent d'IA (Gemini): traducció, explicacions i informe per a l'empresa
│   ├── argos_api.py              # Client de l'API d'Argos (Gemini i Shodan sense clau de l'usuari)
│   ├── report_generator.py       # Generació d'informes HTML/PDF/JSON/CSV
│   ├── portal_client.py          # Connexió amb el portal (sessió, expedients, auditories)
│   ├── tls.py                    # Completa la cadena de certificats si el servidor no l'envia
│   ├── expedient_io.py           # Mode fitxer: expedients i auditories sense connexió directa
│   ├── updates.py                # Comprovació de versions noves a GitHub
│   └── session_io.py             # Desar/carregar sessions i comparació amb baseline
├── gui/
│   ├── app.py                    # Finestra principal
│   ├── theme.py                  # Identitat corporativa (des de branding.json) i colors
│   ├── widgets/                  # Consola, dependències, comparació i diàlegs del portal
│   └── tabs/                     # Pestanyes: Tauler, Expedients, Reconeixement, OSINT, Xarxa, SSH, SMB, Sistema, CVE, Quant a
└── utils/
    ├── askpass.py                 # Finestra de contrasenya de sudo quan no hi ha terminal
    ├── shell.py                   # Execució asíncrona de comandes externes
    └── resources.py               # Resolució de rutes compatible amb PyInstaller
```

### Marca configurable (branding)

Perquè la mateixa aplicació es pugui adaptar a diferents organitzacions sense tocar el codi
font, la identitat de marca (nom de producte, empresa, colors corporatius, enllaços de suport
i documentació, adreça del portal de clients) es defineix a [data/branding.json](data/branding.json)
i es carrega en arrencar. Editar aquest fitxer i reiniciar l'aplicació n'és suficient; si no existeix o està
incomplet, s'apliquen valors per defecte perquè l'aplicació sempre funcioni.

## 5. Generació de l'executable amb PyInstaller

Amb l'entorn virtual activat i les dependències instal·lades (`pyinstaller` ja és al
`requirements.txt`), des del directori arrel del projecte:

### Linux / Ubuntu (prioritari)

```bash
pyinstaller \
  --name SentinelX \
  --onedir \
  --windowed \
  --add-data "data:data" \
  --collect-all customtkinter \
  --collect-all darkdetect \
  --collect-all PIL \
  --collect-all certifi \
  main.py
```

### Windows (referència)

```powershell
pyinstaller `
  --name SentinelX `
  --onedir `
  --windowed `
  --add-data "data;data" `
  --collect-all customtkinter `
  --collect-all darkdetect `
  --collect-all PIL `
  --collect-all certifi `
  main.py
```

### Resultat

La carpeta distribuïble final es genera a `dist/SentinelX/`, amb l'executable
(`SentinelX` a Linux, `SentinelX.exe` a Windows) i tots els recursos necessaris
(incloent-hi `data/cve_signatures.json`). Aquesta carpeta és **autocontinguda pel que
fa a dependències de Python**, però continua necessitant que `nmap`, `traceroute`, etc.
estiguin instal·lats al sistema operatiu on s'executi, ja que es criden com a binaris
externs (el health-check inicial ho verificarà i ho indicarà si no és així).

Per distribuir l'aplicació, comprimeix o copia sencera la carpeta `dist/SentinelX/`.

### Notes sobre els flags de `--collect-all`

- `customtkinter` / `darkdetect` / `PIL`: aquestes llibreries carreguen recursos (temes JSON,
  fonts, detecció de tema del sistema) en temps d'execució que PyInstaller no detecta
  automàticament per anàlisi estàtica de codi.
- `certifi`: assegura que el certificat d'autoritats (CA bundle) necessari per a les consultes
  HTTPS a la API de la NVD s'inclou a l'executable final.

Si es vol regenerar la configuració de build (fitxer `.spec`), la primera execució de
`pyinstaller` en genera un automàticament al directori arrel, que es pot editar i reutilitzar
en compilacions posteriors (`pyinstaller SentinelX.spec`).

## 6. Notes tècniques addicionals

- La correlació de CVE per versió (mòdul local) fa servir una coincidència simplificada
  (producte + prefix de versió) amb finalitats docents; no substitueix un escàner CPE/CVE
  professional complet com OpenVAS o Nessus.
- La consulta en línia a la NVD API és opcional (checkbox a la pestanya de Vulnerabilitats) i
  degrada de forma silenciosa al mode local si no hi ha connexió a Internet. Només es consulta quan
  es coneix la versió del servei, perquè la cerca només pel nom (p. ex. «ssh») dona CVE que no hi
  tenen res a veure.
- La detecció d'exploits públics mitjançant `searchsploit` és purament informativa: l'aplicació
  no descarrega, executa ni conté cap codi d'explotació.

## 7. Expedients i portal de clients

SentinelX treballa amb els mateixos **expedients** que la web d'Argos
([argoscyberdefense.tech](https://argoscyberdefense.tech)). Un expedient és un encàrrec
d'auditoria d'una empresa client: agrupa l'auditoria inicial i les **reauditories** posteriors, i
permet comprovar si el client ha corregit les vulnerabilitats. Els resultats publicats es poden
consultar a l'**Àrea de clients** de la web.

### Connexió directa (inici de sessió d'administrador)

1. Pestanya **Expedients** → escriviu l'adreça del portal i premeu **Inicia la sessió**.
2. Entreu amb el vostre **usuari administrador de la web** (la sessió dura 8 hores i té la
   mateixa protecció que la web: després de 3 intents fallits cal esperar).
3. Trieu l'empresa i obriu l'expedient (o creeu-ne un amb **Nou expedient**):
   - si l'expedient ja té auditories, la darrera es carrega com a **auditoria de referència** i
     la sessió nova és una **reauditoria** amb el mateix objectiu;
   - si no en té, és l'auditoria inicial.
4. Feu els escaneigs habituals. Amb l'opció **Desa automàticament** activada, cada minut que hi
   hagi canvis SentinelX desa els resultats a l'expedient com a **esborrany** (el client no el veu).
5. **Compara amb l'auditoria anterior** mostra què s'ha resolt, què és nou, què continua pendent i
   què no s'ha pogut verificar (equips que aquesta vegada no s'han detectat).
6. **Publica per al client** publica l'auditoria (amb l'informe PDF) a l'Àrea de clients. També es
   pot revisar i publicar des del panell d'administració de la web.

### Mode fitxer (sense connexió amb el portal)

Si l'equip de l'auditor no pot connectar amb el portal (per exemple, perquè audita una xarxa
sense Internet o la xarxa bloqueja la connexió), els expedients s'intercanvien en fitxers:

1. A la web, fitxa de l'expedient → **Fitxer per a SentinelX** (descarrega un `.json`).
2. A SentinelX → **Obre un fitxer d'expedient**: es carrega la darrera auditoria com a referència.
3. Feu la reauditoria i compareu-la igual que en la connexió directa.
4. **Exporta per al portal** genera un fitxer amb els resultats (i el PDF).
5. A la web → **Administració → Informes → Puja una auditoria**: el fitxer queda vinculat a
   l'expedient automàticament.

SentinelX detecta quan el portal bloqueja la connexió i ho indica amb un missatge.

### Seguretat

- Tota la comunicació es fa per **HTTPS**; SentinelX no envia credencials per HTTP (excepte a
  `localhost`, per a proves) i no segueix redireccions.
- La contrasenya no es desa mai: l'inici de sessió retorna un testimoni de sessió que només es
  manté en memòria, caduca al cap de 8 hores i l'administrador el pot revocar des de la web
  (Administració → SentinelX). Al servidor només se'n desa el resum SHA-256.
- Només es desen l'adreça del portal i el darrer correu, fora de la carpeta de l'aplicació i amb
  permisos `600`: `~/.config/sentinelx/portal.json` (Linux) o `%APPDATA%\SentinelX\portal.json`
  (Windows). Si executeu SentinelX amb `sudo`, es desen al perfil de `root`.
- El portal valida i normalitza totes les dades rebudes, les desa **xifrades amb AES-256-GCM** i
  cada client només pot veure les auditories **publicades** de la seva empresa.

### API (per a integracions)

| Mètode | Punt | Descripció |
|--------|------|------------|
| `POST` | `/api/v1/sessio.php` | Inicia la sessió (`email`, `contrasenya`, `equip`) i retorna un testimoni |
| `DELETE` | `/api/v1/sessio.php` | Tanca la sessió |
| `GET`  | `/api/v1/estat.php` | Comprova la sessió |
| `GET`  | `/api/v1/empreses.php` | Empreses client actives |
| `GET`  | `/api/v1/expedients.php` | Expedients (`?empresa_id=`, `?estat=`) o detall amb l'historial (`?id=`) |
| `POST` | `/api/v1/expedients.php` | Crea un expedient (`empresa_id`, `titol`, `objectiu`, `notes`) |
| `GET`  | `/api/v1/informes.php?id=N` | Auditoria completa (per a reauditories) |
| `POST` | `/api/v1/informes.php` | Desa una auditoria (`expedient_id`, `informe`, `estat`, `pdf`, `informe_id` per actualitzar un esborrany) |

El testimoni s'envia a `Authorization: Bearer ...` (i a `X-Argos-Token`, perquè alguns hostings
no passen la primera capçalera a PHP). Les respostes són JSON amb el camp `ok`; en cas d'error,
`error.missatge` n'explica el motiu.

### Solució de problemes

| Missatge | Causa i solució |
|----------|-----------------|
| *La connexió amb el portal s'ha aturat en una verificació antirobots...* | Un servidor intermediari o la protecció antirobots ha retornat una pàgina en lloc de l'API. Torneu-ho a provar més tard o des d'una altra xarxa, o feu servir el mode fitxer. |
| *No s'ha pogut verificar el certificat HTTPS del portal...* | El certificat SSL de la web no està instal·lat o ha caducat, o la xarxa inspecciona el trànsit HTTPS (centres educatius, empreses). Si el servidor envia el certificat sense l'intermedi, SentinelX el completa sol (Let's Encrypt). |
| *Massa intents fallits...* | Després de 3 intents fallits cal esperar 5 minuts (després 15 i 60). |
| *Només els administradors poden iniciar la sessió a SentinelX* | L'usuari és un client. Feu servir un usuari administrador. |
| *La sessió ha caducat* | Han passat 8 hores o un administrador ha tancat la sessió. Torneu a iniciar-la. |
| *El portal redirigeix la petició a...* | Feu servir l'adreça exacta que indica el missatge (p. ex. sense `www`). |
| *La petició supera la mida màxima permesa* | Reduïu l'abast de l'auditoria (o dividiu-la en diversos expedients). |

## 8. Reconeixement passiu amb Shodan

[Shodan](https://www.shodan.io) rastreja Internet contínuament i desa el que respon cada adreça
pública (ports, banners, productes i versions). Consultar-lo és **reconeixement passiu**: les dades
ja són a Shodan, de manera que no s'envia cap paquet a la xarxa de l'objectiu i els tallafocs no
detecten res. Per això és la primera fase de l'auditoria, abans dels escanejos actius amb nmap.

### Clau de l'API

Amb l'API d'Argos configurada (`api_url` a `data/branding.json`) **no cal cap clau**: les consultes
es fan amb la clau de l'empresa a través del servidor d'Argos. Per fer servir una clau pròpia:

1. Creeu un compte a [account.shodan.io](https://account.shodan.io) i copieu-hi la clau de l'API.
2. Pestanya **Reconeixement passiu** → rodeta ⚙ → enganxeu la clau i premeu **Desa la clau**. Es desa a
   `~/.config/sentinelx/shodan.json` (Linux) o `%APPDATA%\SentinelX\shodan.json` (Windows), amb
   permisos `600`. També es pot fer servir la variable d'entorn `SHODAN_API_KEY`, que té prioritat.
3. **Comprova el pla** mostra el pla de la clau i els crèdits de consulta.

La clau no s'escriu mai al codi ni s'envia al portal: aquest repositori és públic.

### Funcions

| Funció | Què mostra | Pla gratuït |
|--------|-----------|-------------|
| Consulta d'host | IP, noms de domini, ports oberts, organització o ISP, ubicació, darrera actualització | Sí |
| Identificació de serveis | Producte i versió de cada port (o el banner, si Shodan no l'ha identificat) | Sí |
| Cerca de serveis | Primers 5 o 10 equips amb el producte: IP, port i organització o ISP | No: es mostra el resum per ports, organitzacions, països i productes |

**Afegeix a l'auditoria** passa l'equip consultat a la sessió: si nmap ja l'havia escanejat, només
s'hi afegeixen els ports que no hi eren. Els serveis queden amb l'estat `open (Shodan)`, es poden
correlacionar a **Vulnerabilitats i CVE**, es desen a l'expedient i, a l'informe, porten un asterisc
perquè es vegi que no s'han confirmat amb un escaneig actiu.

### Des del terminal

```bash
venv/bin/python3 shodan_recon.py
```

El menú té les mateixes funcions (consulta d'host, identificació de serveis, cerca i estat de la
clau) i fa servir el mateix mòdul (`core/shodan_intel.py`) que la pestanya.

### Missatges habituals

| Missatge | Causa i solució |
|----------|-----------------|
| *És una adreça privada o reservada* | Shodan només coneix adreces públiques. Per a la xarxa interna, feu servir l'Auditoria de Xarxa. |
| *Shodan no té informació d'aquesta IP* | Shodan no l'ha indexada o no hi ha trobat ports oberts. |
| *El pla de la clau de Shodan no permet aquesta consulta* | La cerca amb resultats necessita crèdits de consulta (Shodan Membership o pla acadèmic). |
| *Falta la llibreria de Shodan* | Executeu `./install_dependencies.sh` o `venv/bin/pip install shodan`. |

## 9. Cerca OSINT amb The Harvester

[The Harvester](https://github.com/laramies/theHarvester) recull correus, subdominis, adreces IP i
noms associats a un domini a partir de fonts públiques (cercadors, certificats, DNS passiu...). És
recol·lecció d'informació (*information gathering*): no s'escaneja l'objectiu.

### Instal·lació

`./install_dependencies.sh` l'instal·la sol: amb apt si la distribució en té paquet (Kali) i, si no
(Ubuntu), la versió 4.11.1 des de GitHub a `sentinelx/tools/theHarvester` amb uv, que descarrega el
Python 3.14 que necessita l'eina, i crea l'enllaç `~/.local/bin/theHarvester` perquè l'ordre funcioni
des de qualsevol terminal (cal obrir-ne un de nou després d'instal·lar). Si ja és al PATH
(`theHarvester`), es fa servir aquest.

### Ús

- **Pestanya OSINT**: domini objectiu, font de dades (google, bing, linkedin o all) i, si es vol,
  fitxer de resultats. La pestanya mostra la comanda abans d'executar-la, la sortida en temps real i
  un resum de correus, hosts i IP.
- **Terminal**: opció 5 de `venv/bin/python3 shodan_recon.py`, amb les mateixes preguntes.

Totes dues construeixen la comanda i la llancen amb `subprocess`:

```bash
theHarvester -d iesebre.cat -b all -l 500 -f resultats
```

- `-f` desa els resultats en **XML i JSON** (`resultats.xml` i `resultats.json`). Les versions 4.x de
  The Harvester ja no generen HTML.
- **google** i **bing** s'han retirat de The Harvester (la 4.11.1 no les té): SentinelX ho avisa i
  proposa **all** (totes les fonts) o **linkedin**. Algunes fonts de «all» necessiten claus d'API
  (`~/.theHarvester/api-keys.yaml`); sense clau, The Harvester se les salta.

## 10. Assistent d'IA (Google Gemini)

SentinelX pot fer servir [Gemini](https://ai.google.dev) per fer les auditories entenedores per a
persones sense coneixements tècnics. El model principal és Gemini 3.5 Flash-Lite (ràpid i poc saturat);
si no respon, prova Gemini 3.5 Flash i, a través de l'API d'Argos, la IA de Cloudflare (Gemma 4). L'informe i les
explicacions indiquen quina IA ha redactat el text.

- **Informe senzill per a l'empresa** (es genera en sincronitzar amb el portal i el client el descarrega
  des de l'informe): PDF per a la direcció amb el nivell de risc,
  un resum, els riscos principals explicats sense tecnicismes (què passa, què podria passar, urgència i
  què cal fer), recomanacions i glossari.
- **Explica amb IA** (pestanya Vulnerabilitats i CVE, o doble clic sobre una troballa): què és, quin
  risc té per a l'empresa i què cal fer.
- **Traducció al català** de les descripcions de la NVD i dels scripts NSE. Sense IA, les de la NVD es
  mostren en castellà quan n'hi ha traducció.

### Configuració

**No cal cap clau** si SentinelX té configurada l'**API d'Argos** (camp `api_url` de
[data/branding.json](data/branding.json), vegeu [`argos-api/`](../argos-api/README.md)): les consultes
de Gemini i de Shodan es fan a través del servidor d'Argos, amb les claus de l'empresa. Una clau
pròpia només cal si es vol fer servir la de l'usuari:

1. Creeu una clau a [aistudio.google.com/apikey](https://aistudio.google.com/apikey). Si Google respon
   que el pla gratuït no està disponible per al projecte, cal activar-hi la facturació
   ([aistudio.google.com/billing](https://aistudio.google.com/billing)) o fer servir un altre projecte.
2. Pestanya **Quant a / Crèdits** → apartat «Assistent d'IA» → enganxeu la clau, **Desa** i
   **Comprova**. Es desa a `~/.config/sentinelx/ia.json` (permisos `600`); la variable d'entorn
   `GEMINI_API_KEY` té prioritat. El model per defecte és `gemini-flash-latest`.

### Privacitat

Les dades de l'auditoria s'envien a Google. Amb l'opció **Amaga les IP i els noms dels equips**
(activada per defecte), SentinelX hi envia àlies («Equip 1», «la xarxa auditada») i torna a posar les
dades reals a la resposta. Els textos de la IA s'han de revisar abans d'entregar-los al client: l'informe
i les explicacions ho indiquen.

## 11. Escaneig amb Nmap per modalitats

La pestanya **Auditoria de Xarxa** i l'script `escaneig.py` (de Mouhammed Oualy, integrat a
SentinelX) fan servir el mòdul `core/nmap_modes.py`, basat en la llibreria
[python-nmap](https://pypi.org/project/python-nmap/):

| Modalitat | Opcions de nmap | Abast |
|-----------|-----------------|-------|
| 1. Descobriment d'hosts actius | `-sn` | IP, rang o subxarxa |
| 2. Ports oberts | `--open` | ports habituals, una llista o rang, o tots |
| 3. Serveis i versions | `-sV --open` (i `-O`, `-sU` opcionals) | un port, un rang o tots els ports |
| 4. Vulnerabilitats conegudes | `-sV --script vuln --open` | els serveis dels ports indicats |

Els resultats passen a la sessió d'auditoria (Tauler i Expedients). A la modalitat 4,
SentinelX hi afegeix les troballes «VULNERABLE» dels scripts NSE i els CVE que llista l'script
`vulners` (els 20 de més puntuació per servei). `vulners` compara només el número de versió: en
distribucions com Ubuntu, que corregeixen errors sense canviar-lo, cal verificar cada CVE.

```bash
venv/bin/python3 escaneig.py
```

Feu servir aquestes modalitats només sobre xarxes i equips que tingueu autorització per auditar.

## 12. Auditoria SSH amb ssh-audit

La pestanya **Auditoria SSH** i l'script `auditoria_ssh.py` fan servir el mòdul `core/ssh_audit.py`,
que executa [ssh-audit](https://github.com/jtesta/ssh-audit) en format JSON contra el servidor.
`install_dependencies.sh` l'instal·la a l'entorn virtual; si hi falta, la pestanya i l'script
l'instal·len amb pip.

Per a cada servidor es mostra en forma d'arbre:

- el banner i la versió del protocol;
- les claus d'host (mida i empremta SHA256), els algorismes de xifratge, MAC i intercanvi de claus,
  marcats com a correctes, amb avisos o obsolets / insegurs segons ssh-audit;
- els mètodes d'autenticació que accepta el servidor (ssh-audit no els comprova: SentinelX els
  demana amb el client `ssh` sense provar cap credencial); la contrasenya i el mode interactiu
  es marquen com a avís;
- les recomanacions d'ssh-audit.

L'auditoria es desa a la sessió (i a la secció «Auditoria SSH» de l'informe tècnic), i les troballes
s'afegeixen al servei SSH de l'equip (Tauler i Expedients). Les notes d'ssh-audit es mostren en català.
L'script desa les auditories a `auditories_ssh.json`, dins la carpeta de configuració de SentinelX.

```bash
venv/bin/python3 auditoria_ssh.py
```

ssh-audit obre diverses connexions al servidor (també mesura si limita les connexions): feu-lo
servir només sobre servidors que tingueu autorització per auditar.

## 13. Enumeració SMB / NetBIOS amb enum4linux

La pestanya **Enumeració SMB** i l'script `enumeracio_smb.py` fan servir el mòdul
`core/enum4linux.py`, que executa [enum4linux](https://github.com/CiscoCXSecurity/enum4linux) i en
converteix la sortida de text a dades estructurades. `install_dependencies.sh` instal·la `smbclient`
(inclou `rpcclient`), descarrega enum4linux a `tools/` (a Kali fa servir el paquet `enum4linux`) i
polenum per a la política de contrasenyes.

- **Objectiu**: una IP, un nom d'equip o un rang (p. ex. `192.168.1.0/24`, com a molt /24). En un
  rang, nmap busca primer els equips amb el port 139 o 445 obert i després s'enumeren un a un.
- **Opcions**: usuaris (`-U`), grups i membres (`-G`), recursos compartits (`-S`), política de
  contrasenyes (`-P`), sistema operatiu (`-o`), noms NetBIOS (`-n`), impressores (`-i`), RID cycling
  (`-R rang`) i detall (`-d`). Sense usuari es prova una sessió nul·la.
- **Resultats**: grup de treball o domini, SID, sessió nul·la, sistema, recursos (connexió, llistat i
  escriptura), usuaris, grups, política de contrasenyes i impressores. La informació explotable
  (sessió nul·la, recursos llegibles o amb escriptura) es ressalta en vermell, i la sensible
  (usuaris enumerables, política feble, comptes privilegiats) en taronja.

Els resultats es desen a la sessió (i a la secció «Enumeració SMB» de l'informe tècnic) i les troballes
s'afegeixen al servei SMB de l'equip (Tauler i Expedients). L'script desa les enumeracions a `enumeracions_smb.json` i pot exportar l'última a JSON.

```bash
venv/bin/python3 enumeracio_smb.py
```

enum4linux fa moltes consultes SMB i RPC a l'equip: feu-lo servir només sobre equips que tingueu
autorització per auditar.

## 14. Avisos per Telegram

Integració de Lluc Sarrà Masdeu. La pestanya **Telegram** envia el resum de cada auditoria (escaneig de
xarxa, ssh-audit, enum4linux i anàlisi de CVE) a Telegram, i el bot respon ordres com `/estat`, `/resum`,
`/troballes`, `/equips` o `/informe` (PDF).

- **Sense configurar res**: si no hi ha token, els avisos s'envien amb el bot d'Argos a través de l'API
  d'Argos, als xats definits als secrets `TELEGRAM_TOKEN` i `TELEGRAM_CHATS` del Worker.
- **Token propi** (opcional; cal per al mode d'ordres): a la rodeta ⚙ de la pestanya Telegram, enganxeu el token del bot creat amb @BotFather. Es desa
  al clauer del sistema (GNOME Keyring); si no n'hi ha, a `~/.config/sentinelx/telegram.json` amb permisos `600`.
- **Xats autoritzats**: cada treballador obre el bot i prem *Start*; després, **Detecta xats** els
  mostra i demana confirmació per a cadascun. Els avisos s'envien a tots els xats de la llista, i el bot
  no envia ni respon res a cap altre xat (respon «Bot privat») encara que algú el trobi a Telegram.
- **Mode d'ordres**: activeu-lo en un sol ordinador; Telegram només deixa que un programa llegeixi les
  ordres del bot alhora.

```bash
venv/bin/python3 telegram_cli.py configura   # token i xats autoritzats (pregunta per cada xat)
venv/bin/python3 telegram_cli.py prova
```

Variables d'entorn per a servidors: `SENTINELX_TELEGRAM_TOKEN` i `SENTINELX_TELEGRAM_CHAT_ID` (IDs
separats per comes).
