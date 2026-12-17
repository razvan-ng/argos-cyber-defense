"""Línia d'ordres de la integració de SentinelX amb Telegram.

Exemples:
  python telegram_cli.py configura                     # desa el token i els xats autoritzats
  python telegram_cli.py prova                         # valida el token (getMe) i envia un missatge de prova
  python telegram_cli.py detecta                       # mostra els ID dels xats que han escrit al bot
  python telegram_cli.py audita ssh-audit 192.168.56.4 # executa l'eina i envia el resum
  python telegram_cli.py audita enum4linux 192.168.56.4
  python telegram_cli.py sessio sessio_auditoria.json [--pdf]   # envia el resum d'una sessió desada
  python telegram_cli.py missatge "Text lliure"
"""
import argparse
import getpass
import sys

from core import telegram_config as cfg
from core import telegram_notifier as tg
from core import enum4linux, ssh_audit
from core.telegram_reports import smb_payload, ssh_payload
from core.telegram_service import TelegramService


def _require():
    token, _ = cfg.load_token()
    chat = cfg.load_settings()["chat_id"]
    if not (token and chat):
        sys.exit("Falta configurar el bot: python telegram_cli.py configura")
    return token, chat


def cmd_configura(_args):
    token = getpass.getpass("Token del bot (no es mostra en pantalla): ").strip()
    info = tg.get_bot_info(token)
    print(f"✔ Token vàlid: bot «{info['first_name']}» (@{info['username']})")
    where = cfg.save_token(token)
    chat = input("IDs dels xats autoritzats, separats per comes (buit per detectar-los): ").strip()
    if not chat:
        chats = tg.detect_chats(token)
        if not chats:
            sys.exit("Cap xat trobat. Cada treballador ha d'enviar /start al bot i cal tornar-ho a provar.")
        # Cada xat s'autoritza a mà: qualsevol persona pot escriure al bot
        chosen = [str(c["id"]) for c in chats
                  if input(f"Autoritzar «{c['name']}» (id {c['id']})? [s/N] ").strip().lower() in ("s", "si", "sí")]
        if not chosen:
            sys.exit("No s'ha autoritzat cap xat.")
        chat = ", ".join(chosen)
    settings = cfg.load_settings()
    settings["chat_id"] = chat
    path = cfg.save_settings(settings)
    print(f"✔ Token desat a: {where} | configuració a {path} (permisos 600)")


def cmd_prova(_args):
    token, chat = _require()
    info = tg.get_bot_info(token)
    print(f"✔ Bot @{info['username']} connectat")
    tg.send_telegram_message(chat, "🛡️ <b>SentinelX</b> | prova des de la línia d'ordres ✅", token)
    print("✔ Missatge de prova enviat")


def cmd_detecta(_args):
    token, _ = cfg.load_token()
    for chat in tg.detect_chats(token):
        print(f"{chat['id']:>16}  {chat['type']:<10} {chat['name']}")


def cmd_audita(args):
    token, chat = _require()
    if args.eina == "ssh-audit":
        payload = ssh_payload(ssh_audit.run_audit(args.objectiu, args.port or 22))
    else:
        payload = smb_payload(enum4linux.run_enum(args.objectiu, on_line=print))
    service = TelegramService()
    message = service.build_findings_message(*payload)
    print("\n--- Missatge que s'envia a Telegram ---\n" + message)
    tg.send_telegram_message(chat, message, token)
    print("\n✔ Resum enviat a Telegram")


def cmd_sessio(args):
    from core.report_generator import ReportGenerator
    from core.session_io import load_session
    token, chat = _require()
    session = load_session(args.fitxer)
    service = TelegramService()
    tg.send_telegram_message(chat, service.build_session_message(session), token)
    print("✔ Resum enviat")
    if args.pdf:
        path = service.make_pdf(ReportGenerator(session, "Argos Cyber Defense", "SentinelX"))
        tg.send_telegram_document(chat, path, token, caption="📄 Informe d'auditoria complet")
        print(f"✔ PDF enviat ({path})")


def cmd_missatge(args):
    token, chat = _require()
    tg.send_telegram_message(chat, args.text, token, parse_mode=None)
    print("✔ Enviat")


def main():
    p = argparse.ArgumentParser(description="SentinelX | notificacions de Telegram")
    sub = p.add_subparsers(dest="ordre", required=True)
    sub.add_parser("configura").set_defaults(fn=cmd_configura)
    sub.add_parser("prova").set_defaults(fn=cmd_prova)
    sub.add_parser("detecta").set_defaults(fn=cmd_detecta)
    a = sub.add_parser("audita")
    a.add_argument("eina", choices=["ssh-audit", "enum4linux"])
    a.add_argument("objectiu")
    a.add_argument("--port", type=int)
    a.set_defaults(fn=cmd_audita)
    s = sub.add_parser("sessio")
    s.add_argument("fitxer")
    s.add_argument("--pdf", action="store_true")
    s.set_defaults(fn=cmd_sessio)
    m = sub.add_parser("missatge")
    m.add_argument("text")
    m.set_defaults(fn=cmd_missatge)
    args = p.parse_args()
    try:
        args.fn(args)
    except (tg.TelegramError, ssh_audit.SshAuditError, enum4linux.Enum4linuxError) as exc:
        sys.exit(f"✖ {exc}")


if __name__ == "__main__":
    main()
