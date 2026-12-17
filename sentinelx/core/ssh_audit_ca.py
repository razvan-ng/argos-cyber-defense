"""Traducció al català de les notes de ssh-audit (textos fixos de la seva base de dades).

Les notes que no hi són es mostren en anglès, tal com les dona ssh-audit.
"""
import re

NOTES = {
    "using small 1024-bit modulus": "fa servir un mòdul petit de 1024 bits",
    "using broken & deprecated 3DES cipher": "fa servir el xifratge 3DES, trencat i obsolet",
    "using weak & deprecated Blowfish cipher": "fa servir el xifratge Blowfish, feble i obsolet",
    "using weak & deprecated CAST cipher": "fa servir el xifratge CAST, feble i obsolet",
    "using broken DES cipher": "fa servir el xifratge DES, trencat",
    "using deprecated IDEA cipher": "fa servir el xifratge IDEA, obsolet",
    "using broken MD5 hash algorithm": "fa servir l'algorisme de resum MD5, trencat",
    "using elliptic curves that are suspected as being backdoored by the U.S. National Security Agency":
        "fa servir corbes el·líptiques sospitoses de tenir una porta del darrere de l'NSA dels EUA",
    "CA key uses elliptic curves that are suspected as being backdoored by the U.S. National Security Agency":
        "la clau de la CA fa servir corbes el·líptiques sospitoses de tenir una porta del darrere de l'NSA dels EUA",
    "no encryption/integrity": "sense xifratge ni integritat",
    "using broken RC4 cipher": "fa servir el xifratge RC4, trencat",
    "using deprecated & non-standardized Rijndael cipher": "fa servir el xifratge Rijndael, obsolet i no estàndard",
    "using deprecated RIPEMD hash algorithm": "fa servir l'algorisme de resum RIPEMD, obsolet",
    "using deprecated SEED cipher": "fa servir el xifratge SEED, obsolet",
    "using deprecated Serpent cipher": "fa servir el xifratge Serpent, obsolet",
    "using broken SHA-1 hash algorithm": "fa servir l'algorisme de resum SHA-1, trencat",
    "using small ECC modulus": "fa servir un mòdul ECC petit",
    "using unknown algorithm": "fa servir un algorisme desconegut",
    "using unproven algorithm": "fa servir un algorisme no provat",
    "using untrusted algorithm developed in secret by a government entity":
        "fa servir un algorisme no fiable desenvolupat en secret per un govern",
    "2048-bit modulus only provides 112-bits of symmetric strength": "un mòdul de 2048 bits només dona 112 bits de seguretat simètrica",
    "using small 64-bit block size": "fa servir una mida de bloc petita (64 bits)",
    "using weak cipher mode": "fa servir un mode de xifratge feble",
    "using encrypt-and-MAC mode": "fa servir el mode encrypt-and-MAC",
    "using experimental algorithm": "fa servir un algorisme experimental",
    "does not provide protection against post-quantum attacks": "no protegeix contra atacs postquàntics",
    "using weak random number generator could reveal the key": "un generador de nombres aleatoris feble pot revelar la clau",
    "using small 64-bit tag size": "fa servir una etiqueta petita (64 bits)",
    "using small 96-bit tag size": "fa servir una etiqueta petita (96 bits)",
    "despite the @openssh.com tag, this was never implemented in OpenSSH":
        "tot i l'etiqueta @openssh.com, OpenSSH no l'ha implementat mai",
    "hybrid key exchange based on post-quantum resistant algorithm and proven conventional X25519 algorithm":
        "intercanvi de claus híbrid: algorisme resistent a atacs postquàntics i l'algorisme convencional provat X25519",
    "hybrid key exchange based on post-quantum resistant algorithm and a suspected back-doored NIST P-curve":
        "intercanvi de claus híbrid: algorisme resistent a atacs postquàntics i una corba P del NIST sospitosa de tenir una porta del darrere",
    "removed since OpenSSH 6.1, removed from specification": "eliminat a OpenSSH 6.1 i de l'especificació",
    "the sntrup4591761 algorithm was withdrawn, as it may not provide strong post-quantum security":
        "l'algorisme sntrup4591761 es va retirar perquè pot no donar prou seguretat postquàntica",
    "pseudo-algorithm that denotes the peer supports RFC8308 extensions": "pseudoalgorisme: l'equip admet les extensions de l'RFC 8308",
    "pseudo-algorithm that denotes the peer supports a stricter key exchange method as a counter-measure to the Terrapin attack (CVE-2023-48795)":
        "pseudoalgorisme: l'equip admet l'intercanvi de claus estricte, que protegeix de l'atac Terrapin (CVE-2023-48795)",
    "vulnerable to the Terrapin attack (CVE-2023-48795), allowing message prefix truncation":
        "vulnerable a l'atac Terrapin (CVE-2023-48795), que permet truncar l'inici dels missatges",
    "increase modulus size to 3072 bits or larger": "augmenteu la mida del mòdul a 3072 bits o més",
    "A bug in OpenSSH causes it to fall back to a 2048-bit modulus regardless of server configuration (https://bugzilla.mindrot.org/show_bug.cgi?id=2793)":
        "Un error d'OpenSSH fa que torni a un mòdul de 2048 bits sigui quina sigui la configuració del servidor "
        "(https://bugzilla.mindrot.org/show_bug.cgi?id=2793)",
}

PATTERNS = [
    (r"available since (.+)", r"disponible des de \1"),
    (r"default cipher since (.+)", r"xifratge per defecte des de \1"),
    (r"default key exchange from (.+) to (.+)", r"intercanvi de claus per defecte de \1 a \2"),
    (r"default key exchange in (.+)", r"intercanvi de claus per defecte a \1"),
    (r"default key exchange since (.+)", r"intercanvi de claus per defecte des de \1"),
    (r"deprecated in (.+)", r"obsolet a \1"),
    (r"disabled in (.+)", r"desactivat a \1"),
    (r"removed in (.+)", r"eliminat a \1"),
    (r"using small (\d+)-bit modulus", r"fa servir un mòdul petit de \1 bits"),
    (r"using small (\d+)-bit hostkey modulus", r"la clau de l'equip fa servir un mòdul petit de \1 bits"),
    (r"using small (\d+)-bit CA key modulus", r"la clau de la CA fa servir un mòdul petit de \1 bits"),
    (r"rated at NIST PQC level (\d) \(at least as hard to break as (.+)\)",
     r"nivell \1 de NIST PQC (almenys tan difícil de trencar com \2)"),
    (r"Be aware that, while this target properly supports the strict key exchange method .*? with this target: (.*?)\.  "
     r"If any CBC ciphers.*",
     r"Aquest servidor admet l'intercanvi de claus estricte contra Terrapin (CVE-2023-48795), però cal que també "
     r"l'admetin tots els clients; si no, continuen sent vulnerables. Aquests algorismes permetrien canals vulnerables "
     r"amb un client sense actualitzar: \1. Podeu eliminar els xifratges CBC de la llista i mantenir els MAC "
     r"*-etm@openssh.com, que són segurs amb xifratges que no siguin CBC."),
]


def translate(note):
    """Nota de ssh-audit en català (o l'original si no se'n coneix la traducció)."""
    if note in NOTES:
        return NOTES[note]
    for pattern, replacement in PATTERNS:
        match = re.fullmatch(pattern, note, flags=re.DOTALL)
        if match:
            return match.expand(replacement).replace("(client only)", "(només client)")
    return note


if __name__ == "__main__":
    assert translate("available since OpenSSH 2.1, Dropbear SSH 0.28") == "disponible des de OpenSSH 2.1, Dropbear SSH 0.28"
    assert translate("available since OpenSSH 9.9 (client only)") == "disponible des de OpenSSH 9.9 (només client)"
    assert translate("default key exchange from OpenSSH 7.4 to 8.9") == "intercanvi de claus per defecte de OpenSSH 7.4 a 8.9"
    assert translate("using small 1536-bit hostkey modulus").endswith("1536 bits")
    assert translate("rated at NIST PQC level 3 (at least as hard to break as AES-192)").startswith("nivell 3")
    assert translate("something new") == "something new"
    print("ok")
