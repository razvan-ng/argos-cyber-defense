# Registre de canvis - SentinelX Audit Suite

Les versions segueixen el format `MAJOR.MENOR.CORRECCIÓ`:

- **MAJOR**: canvis importants en la manera de treballar (p. ex. una integració nova).
- **MENOR**: funcionalitats noves compatibles amb les anteriors.
- **CORRECCIÓ**: errors corregits sense funcionalitats noves.

Cada versió es publica a GitHub Releases amb l'etiqueta `vX.Y.Z`, que ha de coincidir amb el camp
`version` de [`sentinelx/data/branding.json`](sentinelx/data/branding.json).

## [2.13.3] - 2026-12

### Corregit
- La consulta a la NVD fa servir el producte que identifica nmap (CPE) i la branca de la versió: abans no trobava res
  per als serveis d'Ubuntu i Debian (p. ex. «OpenSSH 9.6p1 Ubuntu»).
- Els serveis amb «(Ubuntu)» o «(Debian)» surten com a Possible, perquè poden tenir les correccions sense canviar de versió.

## [2.13.2] - 2026-12

### Canviat
- Missatges del registre més curts a totes les pestanyes.

## [2.13.1] - 2026-12

### Canviat
- L'informe per a l'empresa el redacta el servidor en segon pla: després de sincronitzar, ja es pot tancar SentinelX.

### Corregit
- El codi de l'expedient ja no queda tallat a la capçalera.

## [2.13.0] - 2026-12

### Afegit
- Columna «Fiabilitat» a Vulnerabilitats i CVE, als informes i al portal: Confirmada, Probable o Possible.
- Botó dret sobre una troballa: «Marca com a fals positiu». No surt als informes i a la reauditoria ja ve marcada.

### Canviat
- Les CVE de la NVD que no afecten la versió detectada es descarten.
- La sincronització avisa si s'ha fet sense l'informe per a l'empresa.

## [2.12.5] - 2026-12

### Canviat
- Missatges de confirmació més curts, sense frases explicatives.

### Corregit
- Amb una clau pròpia de Gemini saturada, la IA es fa a través de l'API d'Argos en lloc de fallar.
- El registre de Vulnerabilitats i CVE ja no queda aixafat en finestres baixes.

## [2.12.4] - 2026-12

### Millorat
- «Prova la connexió» (pestanya Telegram) mostra a qui arriben els avisos.

## [2.12.3] - 2026-12

### Corregit
- La vista prèvia del missatge de Telegram ja no perd línies al paquet .deb (Tk 9 no dibuixa els emojis en
  color): s'hi mostra sense icones. El missatge que arriba a Telegram no canvia.

## [2.12.2] - 2026-12

### Canviat
- **Rodeta de configuració**: la clau pròpia de Shodan (Reconeixement passiu) i el token i els xats del bot de
  Telegram, que són opcionals, s'obren en una finestra emergent amb la rodeta ⚙.
- **Expedient de treball**: la capçalera mostra «Treballant a l'expedient …» (clic per anar a Expedients) i
  l'expedient actiu surt a dalt de la pestanya Expedients, amb el botó «Desconnecta't de l'expedient». En obrir
  un altre expedient, demana confirmació per canviar-hi.

### Corregit
- La roda del ratolí no desplaçava els panells al paquet .deb (Tk 9 a Linux).

## [2.12.1] - 2026-12

### Millorat
- **Telegram sense token**: si no s'hi posa cap token, els avisos s'envien amb el bot d'Argos a través de l'API
  d'Argos, que té el token i els xats dels treballadors com a secrets. Ningú no ha de configurar res a cada
  ordinador. El mode d'ordres continua necessitant el token en un ordinador.

## [2.12.0] - 2026-12

### Afegit
- **Telegram** (integració de Lluc Sarrà): pestanya Telegram, avisos automàtics en acabar l'escaneig de xarxa,
  ssh-audit, enum4linux i l'anàlisi de CVE, botó «Envia a Telegram» a SSH i SMB, enviament de l'informe i del
  PDF, mode d'ordres del bot (/estat, /resum, /troballes, /equips, /informe), historial i `telegram_cli.py`.
  El token es desa al clauer del sistema.
- **Xats autoritzats**: els avisos arriben als xats de la llista (els tres treballadors) i el bot no envia ni
  respon res a cap altre xat. «Detecta xats» demana confirmació per a cada xat abans d'afegir-lo.
- **Botó «Atura»** a la capçalera: surt mentre hi ha una anàlisi en curs (escaneig de xarxa, traceroute, OSINT,
  ssh-audit, enum4linux, anàlisi de CVE, escaneig NSE i traducció) i l'atura.
- **Equip de treball**: doble clic en un equip d'Auditoria de Xarxa, amb confirmació, i la IP passa a Xarxa,
  SSH, SMB i a l'escaneig NSE. La capçalera mostra l'equip actual i es pot canviar amb un altre doble clic.
- Avís en tancar si hi ha canvis sense sincronitzar amb el portal (Sincronitza i tanca, Tanca igualment o
  Cancel·la).

### Millorat
- **Taules sense text desbordat**: el text que no cap acaba en «…» i el text sencer surt a sota en seleccionar
  la fila (ara també a Auditoria de Xarxa i a Sistema Local). Al Tauler, els títols llargs fan salts de línia.
- **NVD**: cada producte i versió es consulta un sol cop (abans, el mateix OpenSSH a cada equip), es respecta
  el límit de la NVD sense clau (5 consultes cada 30 s) en lloc de rebre errors 429, i es torna a provar un cop.
- **IA més ràpida**: Gemini 3.5 Flash-Lite com a model principal (respon en ~1 s), Flash de reserva i la IA de
  Cloudflare si cap dels dos respon. Les descripcions repetides es tradueixen un sol cop.

### Corregit
- enum4linux ja no es pot quedar penjat si no escriu res (p. ex. polenum): s'atura en esgotar el temps.
- Els recursos compartits amb els camps enganxats a la sortida d'enum4linux («Mapping: OKListing: OK») es
  detecten bé.

## [2.11.0] - 2026-12

### Afegit
- **Botó «Sincronitza amb el portal»** a la capçalera: desa l'auditoria a l'expedient obert amb l'informe
  tècnic i l'informe per a l'empresa (IA), i mostra l'estat i l'hora de l'última sincronització.
- **Informe per a l'empresa al portal**: es redacta automàticament amb IA en sincronitzar, desar, publicar o
  exportar, i el client i l'administració el poden descarregar des de l'informe (portal 3.7.0). Si la sessió no
  ha canviat, es reaprofita l'últim; si la IA no respon, l'auditoria es desa igualment.

### Canviat
- **Notes d'ssh-audit en català** (algorismes, recomanacions i notes addicionals).
- **S'ha eliminat la pestanya Informes**: els informes es generen en sincronitzar amb el portal. La configuració
  de la IA (clau pròpia de Gemini i anonimització) és ara a Quant a / Crèdits.

## [2.10.2] - 2026-12

### Millorat
- **Detall sencer de la fila seleccionada** a les taules d'Auditoria SSH, Enumeració SMB i Vulnerabilitats:
  el text que no hi cap (descripcions, notes d'ssh-audit) surt complet a sota de la taula.
- **Vulnerabilitats**: la línia d'estat diu quin servei s'analitza (p. ex. «servei 2 de 3»), quan la IA està
  traduint i, en verd, quan l'anàlisi o l'escaneig NSE han acabat i amb quantes troballes.
- **Informe per a l'empresa (IA)**: barra de progrés i comptador de segons mentre la IA redacta, i missatge en
  verd amb la ruta del PDF quan acaba.

### Eliminat
- La guia «Primers Passos» del Tauler i els textos explicatius sobrers de les pestanyes (SMB, OSINT,
  Reconeixement passiu, Reforçament, Informes, Expedients i Quant a).

## [2.10.1] - 2026-12

### Millorat
- **Auditoria de Xarxa**: cada port obert té la seva fila sota l'equip (port, servei, programa i versió, i
  vulnerabilitats de cada port), en lloc d'anar tots en una sola cel·la que quedava tallada. La taula té barra
  de desplaçament i la fletxa del costat de la IP amaga o mostra els ports.

## [2.10.0] - 2026-12

### Afegit
- **Paquet .deb** (`sentinelx_<versió>_amd64.deb`) a cada release: SentinelX amb el seu propi Python i
  totes les llibreries, enum4linux, polenum i theHarvester. nmap, Samba, traceroute i ufw s'instal·len
  com a dependències. S'instal·la amb `sudo apt install ./sentinelx_<versió>_amd64.deb` o amb doble clic
  (Centre d'aplicacions d'Ubuntu) i surt al menú d'aplicacions. Funciona a Ubuntu 24.04 o posterior (amd64).
- **Actualització des de l'aplicació**: en obrir SentinelX es comprova si hi ha una versió nova i, si s'ha
  instal·lat amb el .deb, es descarrega, se'n comprova el SHA-256 i s'instal·la (demana la contrasenya
  d'administrador). Si s'ha instal·lat amb el .zip, l'avís porta a la descàrrega.
- **Exploit-DB des de l'aplicació**: botó *Instal·la / Actualitza Exploit-DB* a la finestra de comprovació
  d'eines i a Quant a / Crèdits. Descarrega searchsploit i els índexs d'exploits (uns 11 MB) a la carpeta
  de l'usuari, sense permisos d'administrador.
- **Contrasenya de sudo en una finestra**: si SentinelX s'obre des del menú d'aplicacions (sense terminal),
  les opcions *Usar sudo* demanen la contrasenya amb una finestra pròpia.
- Les notes de cada release de GitHub són l'apartat de la versió d'aquest registre de canvis.

## [2.9.1] - 2026-12

### Corregit
- **Informe PDF**: el resum compta les mateixes troballes que la taula de gravetats (també les del
  reforçament del sistema local), i les cel·les de l'inventari i de les matrius s'ajusten a l'amplada
  de la columna amb la mateixa mida de lletra, sense textos superposats ni paraules tallades.
- El sistema operatiu que posa l'Enumeració SMB a l'equip és llegible (p. ex. «Samba, Ubuntu») en
  lloc de la línia sencera d'enum4linux.
- Vulnerabilitats i CVE: si la NVD no respon, la taula continua mostrant les troballes que ja hi havia a la
  sessió en lloc de quedar buida.
- Separadors « | » en lloc de «·» al Tauler, a la pestanya Expedients i a la capçalera dels informes.

### Documentació
- Manual d'ús complet a la web: [argoscyberdefense.tech/sentinelx/manual/](https://argoscyberdefense.tech/sentinelx/manual/).
- Botó **Manual d'ús** a la pestanya Quant a / Crèdits, que obre el manual.

## [2.9.0] - 2026-12

### Afegit
- **Enumeració SMB / NetBIOS amb [enum4linux](https://github.com/CiscoCXSecurity/enum4linux)**: pestanya
  nova Enumeració SMB i script de terminal `sentinelx/enumeracio_smb.py`, amb el mòdul comú
  `core/enum4linux.py`.
  - Objectiu: una IP, un nom d'equip o un rang de xarxa (fins a /24); en un rang, nmap busca primer
    els equips amb el port 139 o 445 obert.
  - Opcions: usuaris, grups i membres, recursos compartits, política de contrasenyes, sistema
    operatiu, noms NetBIOS, impressores, RID cycling (amb rang de RID) i detall; sessió nul·la o
    usuari i contrasenya.
  - La sortida de text d'enum4linux es converteix a dades estructurades (JSON) i es mostra en
    forma d'arbre, amb la informació explotable en vermell i la sensible en taronja.
  - Els resultats es desen a la sessió, als informes (secció Enumeració SMB a l'HTML i al PDF, i
    `enumeracions_smb` al JSON) i les troballes passen al servei SMB de l'equip.
  - `install_dependencies.sh` instal·la `smbclient`, enum4linux i polenum (política de contrasenyes).

## [2.8.0] - 2026-11

### Afegit
- **Auditoria SSH amb [ssh-audit](https://github.com/jtesta/ssh-audit)**: pestanya nova Auditoria SSH
  i script de terminal `sentinelx/auditoria_ssh.py`, amb el mòdul comú `core/ssh_audit.py`.
  - Mostra en forma d'arbre les claus d'host, els algorismes de xifratge, MAC i intercanvi de claus
    (correctes, amb avisos o obsolets / insegurs), els mètodes d'autenticació que accepta el
    servidor i les recomanacions d'ssh-audit.
  - L'auditoria es desa a la sessió, als informes (secció Auditoria SSH a l'HTML i al PDF, i
    `auditories_ssh` al JSON) i les troballes passen al servei SSH de l'equip.
  - Si ssh-audit no hi és, la pestanya i l'script l'instal·len amb pip a l'entorn de SentinelX.
- Nova dependència de Python: `ssh-audit`.

## [2.7.3] - 2026-11

### Corregit
- **No es podia iniciar la sessió al portal des de la pestanya Expedients**: el portal acceptava
  l'usuari, però el diàleg es tancava abans de llegir el correu i la sessió no arribava a desar-se.
  Ara, després d'iniciar la sessió, es carreguen les empreses i els expedients.

### Canviat
- La web ja no és a InfinityFree sinó en un servidor propi a Azure darrere de Cloudflare, de manera
  que SentinelX s'hi connecta directament. El mode fitxer queda per als equips que no poden connectar
  amb el portal, i s'han tret les referències a l'allotjament antic.
- La detecció de pàgines de verificació antirobots reconeix les de Cloudflare.

## [2.7.2] - 2026-11

### Corregit
- Els missatges d'estat llargs de les pestanyes Auditoria de Xarxa, OSINT i Reconeixement passiu
  eixamplaven tota la finestra; ara salten de línia.

## [2.7.1] - 2026-11

### Canviat
- L'script `escaneig.py` també mostra el resum de vulnerabilitats per servei al final de la
  modalitat 4 (el mateix que la pestanya), perquè la llista de `vulners` és molt llarga.

## [2.7.0] - 2026-11

### Afegit
- **Escaneig amb Nmap per modalitats** a la pestanya Auditoria de Xarxa, a partir de l'script
  `escaneig.py` de Mouhammed Oualy (llibreria python-nmap):
  1. Descobriment d'hosts actius (`-sn`).
  2. Ports oberts d'un host o rang de hosts (`--open`).
  3. Serveis i versions d'un port, un rang de ports o tots els ports (`-sV`).
  4. Vulnerabilitats conegudes amb els scripts NSE de la categoria «vuln», incloent-hi els CVE que
     llista l'script `vulners` per a cada versió (amb la puntuació CVSS i la gravetat).
- Script de terminal `sentinelx/escaneig.py` amb el menú original de les quatre modalitats.
- Nova dependència de Python: `python-nmap`.

### Canviat
- Els resultats d'un escaneig es combinen amb la sessió port per port: escanejar uns quants ports
  ja no esborra els serveis ni les versions dels altres.
- Es validen l'objectiu i els ports abans d'executar nmap (no s'hi poden colar opcions de nmap).
- La modalitat 4, tots els ports i l'UDP demanen confirmació amb el Mode Segur activat.

## [2.6.0] - 2026-11

### Afegit
- **IA de Cloudflare com a reserva gratuïta** a l'API d'Argos: si Gemini està saturat o no està
  disponible, respon Workers AI (Gemma 4 i, si cal, Llama 3.3 70B) amb la quota diària gratuïta.
- L'informe per a l'empresa i les explicacions indiquen quina IA ha redactat el text.

### Canviat
- Models de Gemini actualitzats a `gemini-3.5-flash` (els 2.5 ja no estan disponibles per a comptes
  nous), amb `gemini-3.5-flash-lite` quan el principal està saturat.
- Les traduccions es fan en lots de 5 descripcions i l'espera màxima passa a 180 segons.

### Corregit
- Les respostes de la IA amb text o blocs de codi al voltant del JSON ja no donen error.

## [2.5.0] - 2026-11

### Afegit
- **API d'Argos** (`argos-api/`, Cloudflare Workers): guarda les claus de Gemini i de Shodan de
  l'empresa com a secrets i fa les consultes en nom de SentinelX. Els usuaris **ja no han de posar cap
  clau**: si no en tenen de pròpia, l'assistent d'IA i el reconeixement amb Shodan passen per
  `https://argos-api.argos-api.workers.dev` (camp `api_url` de `data/branding.json` o variable
  `ARGOS_API_URL`). Només admet les peticions de SentinelX, amb un màxim de consultes per minut i
  ordinador.

### Canviat
- Les claus pròpies de Gemini i de Shodan passen a ser opcionals: si l'usuari en desa una, es fa
  servir la seva en lloc de la de l'API d'Argos.

## [2.4.0] - 2026-11

### Afegit
- **Assistent d'IA (Google Gemini)**, configurable a la pestanya Informes (la clau es desa al perfil de
  l'usuari, `ia.json` amb permisos 600, o a la variable d'entorn `GEMINI_API_KEY`):
  - **Informe senzill per a l'empresa** (PDF): nivell de risc, resum per a la direcció, riscos
    principals explicats sense tecnicismes amb la urgència i què cal fer, recomanacions i glossari.
  - **Explica amb IA** (o doble clic) a la pestanya Vulnerabilitats i CVE: què és la troballa, quin
    risc té per a l'empresa i què cal fer, en llenguatge senzill.
  - **Traducció al català** de les descripcions que arriben en anglès o castellà (NVD i scripts NSE).
  - Opció (activada per defecte) per amagar les IP i els noms dels equips abans d'enviar les dades a
    Google: s'envien àlies («Equip 1») i es tornen a posar a la resposta.

### Canviat
- Les descripcions de la NVD es mostren en castellà quan la NVD en té la traducció, en lloc de
  l'anglès. Les dels scripts NSE porten l'explicació en català.
- Si un CVE ja és al diccionari local, no es torna a afegir des de la NVD (sortia repetit).

### Corregit
- La finestra de comprovació d'eines que surt en obrir SentinelX tallava els botons «Tornar a
  comprovar» i «Continuar» (mida fixa de 600×480). Ara els botons sempre es veuen, la finestra és
  més gran i es pot redimensionar.
- La barra de progrés de la pestanya Vulnerabilitats ja no queda mig pintada en repòs.

## [2.3.3] - 2026-11

### Corregit
- Pestanya OSINT: la comanda ocupa tota l'amplada i es veu sencera encara que la ruta del fitxer de
  resultats sigui llarga, i el resum ja no canvia d'amplada en acabar la cerca.

## [2.3.2] - 2026-11

### Canviat
- Quan `install_dependencies.sh` instal·la The Harvester a `sentinelx/tools/`, crea l'enllaç
  `~/.local/bin/theHarvester` (Ubuntu ja té aquesta carpeta al PATH), perquè l'ordre `theHarvester`
  funcioni des de qualsevol terminal i les comandes que mostra SentinelX siguin les de l'enunciat.

## [2.3.1] - 2026-11

### Afegit
- Pestanya **OSINT** a l'aplicació: cerca amb The Harvester amb el domini, la font de dades (google,
  bing, linkedin o all) i, si es vol, el fitxer de resultats (`-f`, en XML i JSON). Mostra la comanda
  abans d'executar-la, la sortida en temps real i un resum de correus, hosts i IP trobats.
- `install_dependencies.sh` instal·la The Harvester 4.11.1: amb apt si la distribució en té paquet
  (Kali) i, si no (Ubuntu), des de GitHub a `sentinelx/tools/theHarvester` amb uv. La pestanya Quant a
  i la comprovació d'eines inicial indiquen si està disponible.
- Mòdul comú `core/harvester.py` per a la pestanya i per a l'opció 5 de `shodan_recon.py`.

### Corregit
- L'opció 5 rebutjava les fonts «all» i «linkedin» amb The Harvester 4.11.1, perquè les buscava a
  l'ajuda de `theHarvester -h`, on no surten. Ara les fonts es consulten a la mateixa eina: «all» i
  «linkedin» funcionen, i «google» i «bing» (retirades de The Harvester) s'expliquen amb un avís.
- L'opció 5 també troba The Harvester quan no és al PATH (instal·lació de `install_dependencies.sh`).

## [2.3.0] - 2026-11

### Afegit
- Opció **5. Cerca OSINT amb The Harvester** al menú de l'script de terminal `sentinelx/shodan_recon.py`:
  demana el domini objectiu i la font de dades (google, bing, linkedin o all), construeix la comanda
  `theHarvester -d <domini> -b <font> -l 500` i la llança amb `subprocess`. Opcionalment desa els
  resultats en un fitxer (paràmetre `-f`). Cal tenir The Harvester instal·lat
  (https://github.com/laramies/theHarvester).
- Si la versió instal·lada de The Harvester no té la font triada, l'script ho avisa i torna a preguntar.

### Canviat
- L'script de terminal només demana la clau de Shodan quan es tria una opció de Shodan.

## [2.2.0] - 2026-11

### Afegit
- Pestanya **Reconeixement passiu** amb l'API de Shodan, per saber què hi ha exposat a Internet
  abans de llançar escanejos actius i sense enviar cap paquet a l'objectiu:
  - **Consulta d'host**: IP, noms de domini associats, ports oberts, organització o ISP,
    ubicació i data de la darrera actualització a Shodan.
  - **Identificació de serveis** (banner grabbing): producte i versió de cada port. Si Shodan no
    ha identificat el producte, es treu del banner (capçalera SSH o `Server:` d'HTTP).
  - **Cerca de serveis**: els primers 5 o 10 equips amb un producte o servei (IP, port i
    organització). Amb el pla gratuït de Shodan, que no permet la cerca, es mostra el resum
    agregat per ports, organitzacions, països i productes.
  - **Afegeix a l'auditoria**: l'equip consultat passa a la sessió (sense substituir els serveis
    trobats amb nmap) i es pot correlacionar amb CVE, comparar i publicar a l'expedient. A
    l'informe, els ports que només coneix Shodan surten marcats amb un asterisc.
- Script de terminal `sentinelx/shodan_recon.py` amb les mateixes funcions i un menú.
- La clau de l'API es desa al perfil de l'usuari (`shodan.json`, permisos 600) o es llegeix de
  la variable d'entorn `SHODAN_API_KEY`. No es guarda mai al codi ni a l'expedient.

### Canviat
- Nova dependència de Python: `shodan` (la llibreria oficial). Si actualitzeu una instal·lació
  existent, torneu a executar `./install_dependencies.sh` o `venv/bin/pip install shodan`.

- La consulta a la NVD només es fa quan es coneix la versió del servei: amb només el nom
  (p. ex. «ssh») retornava CVE antics que no tenien res a veure amb el servei.

### Corregit
- La barra de progrés de l'Auditoria de Xarxa ja no queda mig pintada quan no hi ha cap
  escaneig en curs.

## [2.1.0] - 2026-10

### Afegit
- Inici de sessió al portal amb **verificació en dos passos**: si l'administrador té el 2FA
  activat a la web, la finestra d'inici de sessió demana el codi de l'aplicació d'autenticació
  (o un codi de recuperació). Sense el codi, el portal no obre la sessió.

### Canviat
- Les notícies de la web es recullen ara amb GitHub Actions (workflow «Notícies de la web») i es
  publiquen a la branca `noticies` del repositori, perquè l'allotjament de la web no pot
  connectar amb les fonts externes.

## [2.0.1] - 2026-10

### Corregit
- La connexió amb el portal fallava amb l'error «unable to get local issuer certificate» quan
  el servidor envia el certificat SSL sense el certificat intermedi.
  SentinelX porta ara els certificats intermedis públics de Let's Encrypt
  (`sentinelx/data/certs`) i completa la cadena pel seu compte. La verificació HTTPS continua
  activa: la cadena ha d'acabar en una arrel de confiança i el certificat ha de ser del domini.
- Missatge més clar quan no es pot verificar el certificat del portal (certificat no instal·lat
  o xarxa que inspecciona el trànsit HTTPS).

## [2.0.0] - 2026-10

Integració completa amb la web i l'Àrea de clients d'Argos Cyber Defense.

### Afegit
- Pestanya **Expedients**: inici de sessió amb l'usuari administrador de la web, llista
  d'empreses i expedients, creació d'expedients i expedient actiu.
- **Reauditories**: en obrir un expedient amb auditories, la darrera es fa servir com a
  referència i la comparació mostra les vulnerabilitats resoltes, noves, pendents i no verificades.
- **Desament automàtic** dels resultats a l'expedient (esborrany que s'actualitza cada minut si hi
  ha canvis) i publicació per al client amb l'informe PDF.
- **Mode fitxer** per quan no es pot connectar directament amb el portal: obrir el
  fitxer d'expedient descarregat de la web i exportar l'auditoria per pujar-la.
- Detecció dels allotjaments que bloquegen les aplicacions, amb un missatge clar.
- Avís de **versions noves** publicades a GitHub (a l'inici i a la pestanya Quant a).
- L'exportació JSON inclou el traçat de ruta, la referència de cada CVE i el pla de millora.

### Canviat
- La comparació amb una auditoria anterior (baseline) ara també mostra les vulnerabilitats
  resoltes, els ports tancats i els canvis en el reforçament del sistema.
- La pestanya Informes porta directament a l'expedient per desar o publicar l'auditoria.

## [1.0.0] · 2026-09

Primera versió.

- Tauler amb el resum de l'auditoria, la llista «Què cal arreglar primer?» i el Mode Segur.
- Auditoria de xarxa amb nmap (descobriment, ports, serveis, versions, SO, UDP) i traçat de rutes.
- Auditoria del sistema local i reforçament (actualitzacions, SUID/SGID, comptes de risc).
- Correlació de vulnerabilitats amb CVE (diccionari local, NVD API, Exploit-DB i scripts NSE).
- Informes en HTML, PDF, JSON i CSV.
- Sessions d'auditoria i comparació amb una auditoria anterior.
