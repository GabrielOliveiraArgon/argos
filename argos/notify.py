"""Notices by e-mail and Telegram, and the daily report.

Each firewall speaks of its own events. They are gathered into few messages, and kept while there is no
internet: "the link went down" can only leave after it comes back. Errors shown here are our own words,
because the library's may carry the address of the Telegram call, which contains the token.
"""
import json
import smtplib
import ssl
import threading
import time
import zoneinfo
from collections import deque
from datetime import datetime
from email.message import EmailMessage

from . import ddns

SOURCE = "avisos"                                    # our own events are never sent, or a failure would feed itself
LEVELS = ("info", "warn", "error", "critical")
WORDS = {"info": "Informação", "warn": "Atenção", "error": "Erro", "critical": "Crítico"}
TELEGRAM = "api.telegram.org"
GATHER_S = 5                                         # what happens together goes together
PAUSE_S = 60                                         # between two messages
RETRY_MAX_S = 900
MAX_WAITING = 200
MAX_OWED = 20                                        # messages kept for a channel that does not answer
REPORT_HOUR = 7


def channels(n):
    """What is filled in enough to be used."""
    return [send for send, ready in ((send_mail, n.smtp_host and n.mail_from and n.mail_to),
                                     (send_telegram, n.telegram_token and n.telegram_chat)) if ready]


def send_mail(n, subject, text):
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = subject, n.mail_from, ", ".join(n.mail_to)
    m.set_content(text)
    tls = ssl.create_default_context()
    try:
        with (smtplib.SMTP_SSL(n.smtp_host, n.smtp_port, timeout=20, context=tls) if n.smtp_port == 465
              else smtplib.SMTP(n.smtp_host, n.smtp_port, timeout=20)) as s:
            if n.smtp_port != 465:
                s.ehlo()
                if s.has_extn("starttls"):
                    s.starttls(context=tls)
                elif n.smtp_user:
                    raise OSError("e-mail: o servidor não oferece conexão cifrada, a senha não foi enviada")
            if n.smtp_user:
                s.login(n.smtp_user, n.smtp_password)
            s.send_message(m)
    except smtplib.SMTPAuthenticationError:
        raise OSError("e-mail: usuário ou senha recusados") from None
    except smtplib.SMTPException as e:
        raise OSError(f"e-mail: o servidor recusou a mensagem ({type(e).__name__})") from None
    except ssl.SSLError:
        raise OSError("e-mail: o certificado do servidor não é válido") from None
    except UnicodeError:
        raise OSError("e-mail: usuário, senha ou endereço com caracteres não aceitos") from None
    except OSError as e:
        if str(e).startswith("e-mail:"):
            raise
        raise OSError("e-mail: sem conexão com o servidor") from None


def send_telegram(n, subject, text):
    body = json.dumps({"chat_id": n.telegram_chat, "text": f"{subject}\n\n{text}"[:4000]})     # their limit is 4096
    try:
        status, _ = ddns.fetch("POST", TELEGRAM, f"/bot{n.telegram_token}/sendMessage", {"Content-Type": "application/json"}, body)
    except OSError:
        raise OSError("Telegram: sem conexão") from None
    if status != 200:
        raise OSError({401: "Telegram: token recusado", 404: "Telegram: token recusado", 400: "Telegram: conversa não encontrada",
                       403: "Telegram: o robô não pode escrever nesta conversa"}.get(status, f"Telegram: erro {status}"))


def zone(cfg):
    try:
        return zoneinfo.ZoneInfo(cfg.system.timezone)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        return zoneinfo.ZoneInfo("UTC")


def who(cfg, node):
    """The office and the firewall: the reader may look after several."""
    return " ".join(x for x in ("ARGOS", cfg.system.site_name, f"({cfg.ha.nodes[node].name})" if node in cfg.ha.nodes else "") if x)


def report(cfg, ctx):
    """Figures only: no client and no person."""
    t, level = ctx.store.totals(24), {}
    for l in ("critical", "error", "warn"):
        n = len(ctx.store.events(status=l, limit=1000, since=time.time() - 86400))
        level[l] = "1000 ou mais" if n == 1000 else n
    lines = ["Resumo das últimas 24 horas", "",
             f"Consultas de DNS: {t['dns']}, bloqueadas: {t['blocked']}", f"Conexões barradas pelo firewall: {t['drops']}",
             f"Eventos: {level['critical']} críticos, {level['error']} erros, {level['warn']} avisos", "", "Links de internet:"]
    for id_, g in sorted((ctx.state.get("gateways") or {}).items()):
        ms = f", {g['latency_ms']:.0f} ms" if g["latency_ms"] is not None else ""
        lines.append(f"  {id_}: {'no ar' if g['up'] else 'FORA DO AR'}{ms}")
    top = ctx.store.top("blocked", 24, 10)
    if top:
        lines += ["", "Sites mais bloqueados:"] + [f"  {x['key']}: {x['count']}" for x in top]
    return "\n".join(lines)


class Notifier:
    def __init__(self, ctx):
        self.ctx, self.lock = ctx, threading.Lock()
        self.waiting, self.lost = deque(), 0
        self.next_at, self.error = 0.0, None
        self.again = {}                              # channel -> (pause, when): one that fails does not hold the other
        self.owed = []                               # [(channel, subject, text)] tried and not delivered
        self.stop = ctx.store.subscribe(self._heard)

    def _heard(self, kind, item):
        """In the thread of whoever had the event: only take note."""
        if kind != "event" or item["source"] == SOURCE:
            return
        n = self.ctx.get_config().services.notifications
        if LEVELS.index(item["level"]) < LEVELS.index(n.min_level) or not channels(n):
            return
        with self.lock:
            if not self.waiting:
                self.next_at = max(self.next_at, time.monotonic() + GATHER_S)
            if len(self.waiting) >= MAX_WAITING:
                self.waiting.popleft()
                self.lost += 1
            self.waiting.append(item)

    def say(self, subject, text):
        """Queue a message for every channel."""
        subject = " ".join(subject.split())          # a line break is not accepted in the subject of an e-mail
        for send in channels(self.ctx.get_config().services.notifications):
            self.owed.append((send, subject, text))
            mine = [x for x in self.owed if x[0] is send]
            if len(mine) > MAX_OWED:
                self.owed.remove(mine[0])

    def tick(self):
        """In a worker thread: it may take a minute."""
        now = time.monotonic()
        cfg = self.ctx.get_config()
        n = cfg.services.notifications
        if self.waiting and now >= self.next_at:
            with self.lock:
                items, lost = list(self.waiting), self.lost
                self.waiting.clear()
                self.lost = 0
            tz = zone(cfg)
            lines = [f"{datetime.fromtimestamp(i['ts'], tz):%d/%m %H:%M:%S}  {WORDS[i['level']]}: {i['message']}" for i in items]
            if lost:
                lines.insert(0, f"{lost} avisos mais antigos foram descartados.")
            worst = max(items, key=lambda i: LEVELS.index(i["level"]))
            more = f" (e mais {len(items) - 1})" if len(items) > 1 else ""
            self.say(f"{who(cfg, self.ctx.node)}: {worst['message'][:120]}{more}", "\n".join(lines))
            self.next_at = now + PAUSE_S
        ways = channels(n)
        self.owed = [x for x in self.owed if x[0] in ways]                 # one may have been turned off meanwhile
        self.again = {w: x for w, x in self.again.items() if w in ways and x[0]}
        errors = []
        for way in ways:
            pause, at = self.again.get(way, (0, 0.0))
            for item in [x for x in self.owed if x[0] is way] if now >= at else []:
                try:
                    way(n, *item[1:])
                except (OSError, ValueError) as e:   # ValueError: the library refused to write the message
                    pause = min(RETRY_MAX_S, 2 * pause or PAUSE_S)
                    self.again[way] = pause, time.monotonic() + pause
                    errors.append(str(e) if isinstance(e, OSError) else f"a mensagem não pôde ser montada ({type(e).__name__})")
                    break
                self.owed.remove(item)
                self.again.pop(way, None)
        error = "; ".join(errors) or (self.error if self.again else None)
        if error and error != self.error:
            self.ctx.store.event("warn", SOURCE, f"Aviso não enviado: {error}")
        self.error = error

    def test(self):
        """Straight away, and the person sees the reason of a failure."""
        cfg = self.ctx.get_config()
        n = cfg.services.notifications
        ways = channels(n)
        if not ways:
            raise OSError("preencha e aplique os dados de e-mail ou do Telegram primeiro")
        for send in ways:
            send(n, f"{who(cfg, self.ctx.node)}: teste de aviso", "Se você recebeu esta mensagem, os avisos estão funcionando.")
