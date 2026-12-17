"""Diagnòstic de la connexió amb Telegram (no mostra mai el token)."""
from core import telegram_config as cfg
from core import telegram_notifier as tg

token, origen = cfg.load_token()
print(f"Token carregat des de: {origen or 'enlloc'} -> {tg.mask_token(token)}")
try:
    info = tg.get_bot_info(token)
    print(f"getMe OK: bot «{info.get('first_name')}» @{info.get('username')} (id {info.get('id')})")
    upd = tg._call(token, "getUpdates", data={"timeout": 0})
    print(f"getUpdates: {len(upd)} actualització(ns) pendent(s)")
    for u in upd:
        m = u.get("message") or {}
        print(f"  - xat {m.get('chat', {}).get('id')} ({m.get('chat', {}).get('type')}) text: {m.get('text')!r}")
    hook = tg._call(token, "getWebhookInfo")
    print(f"Webhook configurat: {hook.get('url') or 'cap'}")
    print("Xats detectats:", tg.detect_chats(token))
except tg.TelegramError as exc:
    print("ERROR:", exc)
