#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Personal VPS/domain renewal reminder."""

from __future__ import print_function

import hashlib
import hmac
import json
import os
import secrets
import socketserver
import sys
import threading
import time
import traceback
from datetime import datetime, timedelta
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, urlparse
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
STORE_PATH = os.path.join(DATA_DIR, "store.json")
PASSWORD_NOTE_PATH = os.path.join(DATA_DIR, "initial_password.txt")

HOST = os.environ.get("REMIND_HOST", "127.0.0.1")
PORT = int(os.environ.get("REMIND_PORT", "8787"))
BASE_PATH = os.environ.get("REMIND_BASE_PATH", "").rstrip("/")
PUBLIC_ORIGIN = os.environ.get("REMIND_PUBLIC_ORIGIN", "").rstrip("/")
SCAN_HOUR = 9
SCAN_MINUTE = 0
POINTS = (30, 14, 7, 1, 0)  # 0 means overdue
SESSION_TTL = 12 * 3600
LOGIN_WINDOW = 15 * 60
LOGIN_MAX_FAILS = 5
DEFAULT_USERNAME = "owner"

STORE_LOCK = threading.Lock()
SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
LOGIN_CSRF = {}
LOGIN_CSRF_LOCK = threading.Lock()
LOGIN_FAILS = {}
LOGIN_FAILS_LOCK = threading.Lock()


class ThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def now_local():
    return datetime.now()


def today_str():
    return now_local().strftime("%Y-%m-%d")


def parse_date(value):
    return datetime.strptime(value, "%Y-%m-%d").date()


def ensure_data_dir():
    if not os.path.isdir(DATA_DIR):
        os.makedirs(DATA_DIR)


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000
    ).hex()


def new_store():
    password = secrets.token_urlsafe(9)
    salt = secrets.token_hex(16)
    store = {
        "username": DEFAULT_USERNAME,
        "password_salt": salt,
        "password_hash": hash_password(password, salt),
        "settings": {
            "resend_api_key": "",
            "mail_to": "",
            "scan_hour": SCAN_HOUR,
            "scan_minute": SCAN_MINUTE,
        },
        "resources": [],
        "last_scan_date": "",
        "mail_log": [],
    }
    ensure_data_dir()
    with open(PASSWORD_NOTE_PATH, "w") as fh:
        fh.write(password + "\n")
    try:
        os.chmod(PASSWORD_NOTE_PATH, 0o600)
    except OSError:
        pass
    return store


def load_store():
    ensure_data_dir()
    if not os.path.isfile(STORE_PATH):
        store = new_store()
        save_store(store)
        return store
    with open(STORE_PATH, "r") as fh:
        store = json.load(fh)
    if not store.get("username"):
        store["username"] = DEFAULT_USERNAME
        save_store(store)
    return store


def save_store(store):
    ensure_data_dir()
    tmp = STORE_PATH + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(store, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    if os.path.isfile(STORE_PATH):
        os.remove(STORE_PATH)
    os.rename(tmp, STORE_PATH)
    try:
        os.chmod(STORE_PATH, 0o600)
    except OSError:
        pass


def days_left(expires_on, today=None):
    if today is None:
        today = now_local().date()
    return (parse_date(expires_on) - today).days


def status_of(left):
    if left < 0:
        return "overdue"
    if left <= 30:
        return "soon"
    return "ok"


def status_label(status):
    return {"ok": "正常", "soon": "即将到期", "overdue": "已过期"}[status]


def type_label(kind):
    return {"vps": "服务器", "domain": "域名"}.get(kind, kind)


def applicable_point(left):
    if left < 0:
        return 0
    if left <= 1:
        return 1
    if left <= 7:
        return 7
    if left <= 14:
        return 14
    if left <= 30:
        return 30
    return None


def point_label(point):
    if point == 0:
        return "已过期"
    return "到期前 %s 天" % point


def resource_reminder_state(item):
    state = item.get("reminder") or {}
    if state.get("expires_on") != item.get("expires_on"):
        return {"expires_on": item.get("expires_on"), "sent_points": []}
    sent = state.get("sent_points") or []
    return {"expires_on": item.get("expires_on"), "sent_points": list(sent)}


def mail_ready(store):
    settings = store.get("settings") or {}
    return bool(settings.get("resend_api_key") and settings.get("mail_to"))


def mask_secret(value):
    if not value:
        return ""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "..." + value[-4:]


def append_mail_log(store, ok, message):
    log = store.setdefault("mail_log", [])
    log.insert(0, {
        "at": now_local().strftime("%Y-%m-%d %H:%M:%S"),
        "ok": bool(ok),
        "message": message,
    })
    store["mail_log"] = log[:30]


def send_resend(store, subject, text):
    settings = store.get("settings") or {}
    api_key = (settings.get("resend_api_key") or "").strip()
    mail_to = (settings.get("mail_to") or "").strip()
    if not api_key or not mail_to:
        raise RuntimeError("还没有配置 Resend API Key 或收件邮箱")
    payload = json.dumps({
        "from": "续费提醒 <onboarding@resend.dev>",
        "to": [mail_to],
        "subject": subject,
        "text": text,
    }).encode("utf-8")
    req = Request(
        "https://api.resend.com/emails",
        data=payload,
        headers={
            "Authorization": "Bearer " + api_key,
            "Content-Type": "application/json",
            "User-Agent": "renew-remind/1.0",
        },
    )
    try:
        resp = urlopen(req, timeout=20)
        body = resp.read().decode("utf-8", "replace")
        return body
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        if "1010" in detail:
            raise RuntimeError("Resend 拒绝了请求（1010）。发信客户端标识不被接受。")
        raise RuntimeError("Resend 返回 %s：%s" % (exc.code, detail[:300]))
    except URLError as exc:
        raise RuntimeError("发信网络失败：%s" % exc.reason)


def digest_lines(items):
    lines = []
    for item, left, point in items:
        renew = item.get("renew_url") or "未填写"
        lines.append(
            "- %s（%s / %s）到期 %s，剩余 %s 天，提醒点：%s，续费入口：%s"
            % (
                item.get("name"),
                type_label(item.get("type")),
                item.get("vendor") or "未填商家",
                item.get("expires_on"),
                left,
                point_label(point),
                renew,
            )
        )
    return "\n".join(lines)


def collect_due(store, today=None):
    due = []
    for item in store.get("resources") or []:
        left = days_left(item["expires_on"], today)
        point = applicable_point(left)
        if point is None:
            continue
        state = resource_reminder_state(item)
        if str(point) in [str(x) for x in state["sent_points"]]:
            continue
        due.append((item, left, point))
    due.sort(key=lambda row: (row[1], row[0].get("name") or ""))
    return due


def mark_due_sent(store, due):
    by_id = dict((item["id"], (item, point)) for item, _left, point in due)
    for item in store.get("resources") or []:
        pair = by_id.get(item["id"])
        if not pair:
            continue
        _item, point = pair
        state = resource_reminder_state(item)
        sent = [str(x) for x in state["sent_points"]]
        if str(point) not in sent:
            sent.append(str(point))
        item["reminder"] = {
            "expires_on": item["expires_on"],
            "sent_points": sent,
        }


def run_scan(force=False):
    with STORE_LOCK:
        store = load_store()
        today = today_str()
        if not force and store.get("last_scan_date") == today:
            return {"ran": False, "reason": "already"}
        due = collect_due(store)
        if not due:
            store["last_scan_date"] = today
            append_mail_log(store, True, "今日无到期提醒")
            save_store(store)
            return {"ran": True, "sent": 0, "mailed": False}
        if not mail_ready(store):
            append_mail_log(store, False, "有 %s 条到期提醒，但邮件尚未配置" % len(due))
            save_store(store)
            return {"ran": True, "sent": len(due), "mailed": False, "reason": "mail_unset"}
        subject = "续费提醒：%s 条待处理" % len(due)
        text = "以下资源需要留意续费：\n\n%s\n\n续完后请打开提醒页，点「已续费」并填写新到期日。" % digest_lines(due)
        try:
            send_resend(store, subject, text)
        except Exception as exc:
            append_mail_log(store, False, "汇总邮件发送失败：%s" % exc)
            save_store(store)
            return {"ran": True, "sent": len(due), "mailed": False, "reason": str(exc)}
        mark_due_sent(store, due)
        store["last_scan_date"] = today
        append_mail_log(store, True, "已发送汇总邮件，共 %s 条" % len(due))
        save_store(store)
        return {"ran": True, "sent": len(due), "mailed": True}


def maybe_scan():
    now = now_local()
    store = load_store()
    hour = int((store.get("settings") or {}).get("scan_hour") or SCAN_HOUR)
    minute = int((store.get("settings") or {}).get("scan_minute") or SCAN_MINUTE)
    due_today = now.hour > hour or (now.hour == hour and now.minute >= minute)
    if store.get("last_scan_date") == today_str():
        return
    if due_today:
        run_scan()


def scheduler_loop():
    while True:
        try:
            maybe_scan()
        except Exception:
            traceback.print_exc()
        time.sleep(30)


def safe_equal(left, right):
    left_hash = hashlib.sha256((left or "").encode("utf-8")).digest()
    right_hash = hashlib.sha256((right or "").encode("utf-8")).digest()
    return hmac.compare_digest(left_hash, right_hash)


def new_session():
    token = secrets.token_urlsafe(24)
    csrf = secrets.token_urlsafe(24)
    with SESSIONS_LOCK:
        SESSIONS[token] = {"exp": time.time() + SESSION_TTL, "csrf": csrf}
    return token, csrf


def session_record(token):
    if not token:
        return None
    with SESSIONS_LOCK:
        record = SESSIONS.get(token)
        if not record:
            return None
        if record.get("exp", 0) < time.time():
            SESSIONS.pop(token, None)
            return None
        return record


def session_ok(token):
    return session_record(token) is not None


def session_csrf(token):
    record = session_record(token)
    if not record:
        return ""
    return record.get("csrf") or ""


def drop_session(token):
    with SESSIONS_LOCK:
        SESSIONS.pop(token, None)


def new_login_csrf():
    token = secrets.token_urlsafe(24)
    with LOGIN_CSRF_LOCK:
        LOGIN_CSRF[token] = time.time() + 1800
    return token


def login_csrf_ok(token):
    if not token:
        return False
    with LOGIN_CSRF_LOCK:
        exp = LOGIN_CSRF.pop(token, None)
        if not exp or exp < time.time():
            return False
        return True


def client_ip(handler):
    forwarded = handler.headers.get("X-Real-IP") or handler.headers.get("X-Forwarded-For") or ""
    if forwarded:
        return forwarded.split(",")[0].strip()
    return handler.client_address[0]


def login_blocked(ip):
    now = time.time()
    with LOGIN_FAILS_LOCK:
        stamps = [stamp for stamp in LOGIN_FAILS.get(ip, []) if now - stamp < LOGIN_WINDOW]
        LOGIN_FAILS[ip] = stamps
        return len(stamps) >= LOGIN_MAX_FAILS


def record_login_fail(ip):
    now = time.time()
    with LOGIN_FAILS_LOCK:
        stamps = [stamp for stamp in LOGIN_FAILS.get(ip, []) if now - stamp < LOGIN_WINDOW]
        stamps.append(now)
        LOGIN_FAILS[ip] = stamps


def clear_login_fails(ip):
    with LOGIN_FAILS_LOCK:
        LOGIN_FAILS.pop(ip, None)


def request_is_https(handler):
    proto = (handler.headers.get("X-Forwarded-Proto") or "").lower()
    return proto == "https"


def session_cookie(handler, token, max_age=None):
    parts = ["remind_session=%s" % token, "Path=/", "HttpOnly", "SameSite=Lax"]
    if request_is_https(handler):
        parts.append("Secure")
    if max_age is not None:
        parts.append("Max-Age=%s" % max_age)
    return "; ".join(parts)


def password_strong_enough(password):
    if len(password) < 12:
        return False
    kinds = 0
    if any(ch.islower() for ch in password):
        kinds += 1
    if any(ch.isupper() for ch in password):
        kinds += 1
    if any(ch.isdigit() for ch in password):
        kinds += 1
    if any(not ch.isalnum() for ch in password):
        kinds += 1
    return kinds >= 3


def csrf_input(token):
    return '<input type="hidden" name="csrf" value="%s">' % escape(token or "")


def parse_cookies(header):
    cookies = {}
    if not header:
        return cookies
    for part in header.split(";"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        cookies[key.strip()] = value.strip()
    return cookies


def href(path):
    if not path.startswith("/"):
        path = "/" + path
    return BASE_PATH + path


CSS = """
:root {
  --bg: #eef1f4;
  --ink: #14202b;
  --muted: #5d6b78;
  --card: #ffffff;
  --line: #d7dee6;
  --accent: #0f6e6b;
  --ok: #1f7a4d;
  --soon: #9a6700;
  --overdue: #b42318;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  color: var(--ink);
  background:
    radial-gradient(circle at top right, rgba(15,110,107,.10), transparent 26%),
    linear-gradient(180deg, #f7f9fb 0%, var(--bg) 100%);
}
a { color: inherit; }
.shell { max-width: 1080px; margin: 0 auto; padding: 22px; }
.topbar {
  display: flex; justify-content: space-between; align-items: center;
  gap: 16px; margin-bottom: 22px;
}
.brand { display: flex; align-items: center; gap: 12px; text-decoration: none; }
.mark {
  width: 40px; height: 40px; border-radius: 12px;
  background: var(--ink); color: #fff; display: grid; place-items: center;
  font-weight: 700;
}
.brand strong { display: block; font-size: 18px; }
.brand span { color: var(--muted); font-size: 12px; }
nav { display: flex; gap: 8px; flex-wrap: wrap; }
nav a {
  text-decoration: none; padding: 8px 12px; border-radius: 999px;
  background: rgba(255,255,255,.55); border: 1px solid transparent;
}
nav a:hover { border-color: var(--line); background: #fff; }
.hero, .card, .stat, .item {
  background: var(--card);
  border: 1px solid var(--line);
  box-shadow: 0 10px 30px rgba(48, 36, 20, .05);
}
.hero {
  display: flex; justify-content: space-between; align-items: end;
  gap: 16px; padding: 22px; border-radius: 22px; margin-bottom: 16px;
}
.hero h2, .card h2 { margin: 0 0 6px; font-size: 26px; }
.eyebrow { margin: 0 0 6px; color: var(--accent); font-size: 12px; letter-spacing: .08em; }
.muted { color: var(--muted); font-size: 13px; }
.stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 16px; }
.stat { border-radius: 18px; padding: 16px 18px; }
.stat span { color: var(--muted); font-size: 13px; }
.stat strong { display: block; margin-top: 6px; font-size: 28px; }
.list { display: grid; gap: 12px; }
.item {
  display: grid; grid-template-columns: 1.4fr .7fr .8fr auto;
  gap: 16px; align-items: center; padding: 16px 18px; border-radius: 18px;
}
.item h3 { margin: 0 0 4px; font-size: 18px; }
.days { font-size: 28px; font-weight: 700; line-height: 1; }
.days small { display: block; margin-top: 4px; font-size: 12px; color: var(--muted); font-weight: 500; }
.tag { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; }
.ok { background: #e5f6ec; color: var(--ok); }
.soon { background: #fff1cc; color: var(--soon); }
.overdue { background: #fde8e6; color: var(--overdue); }
.actions { display: flex; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }
.card { border-radius: 22px; padding: 22px; margin-bottom: 16px; }
.grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
label { display: block; margin: 0 0 6px; font-size: 13px; color: var(--muted); }
.field { margin-bottom: 14px; }
input, select, textarea {
  width: 100%; padding: 11px 12px; border: 1px solid var(--line); border-radius: 12px;
  font: inherit; background: #fff;
}
textarea { min-height: 88px; resize: vertical; }
button, .btn {
  display: inline-flex; align-items: center; justify-content: center;
  border: 0; border-radius: 12px; padding: 10px 14px;
  background: var(--ink); color: #fff; font: inherit; cursor: pointer; text-decoration: none;
}
.btn.secondary, button.secondary { background: #efe6d8; color: var(--ink); }
.flash { padding: 12px 14px; border-radius: 14px; margin-bottom: 14px; }
.flash.ok { background: #e5f6ec; }
.flash.err { background: #fde8e6; }
.empty { padding: 28px 8px; color: var(--muted); }
.login-wrap { min-height: 100vh; display: grid; place-items: center; padding: 24px; }
.login-card { width: min(420px, 100%); }
.logs { margin: 0; padding-left: 18px; }
.logs li { margin: 8px 0; }
@media (max-width: 800px) {
  .stats, .grid-2, .item { grid-template-columns: 1fr; }
  .hero, .topbar { flex-direction: column; align-items: stretch; }
  .actions { justify-content: flex-start; }
}
"""


def layout(title, body, authed=True):
    nav = ""
    if authed:
        nav = """
        <nav>
          <a href="%s">看板</a>
          <a href="%s">新增</a>
          <a href="%s">设置</a>
          <a href="%s">退出</a>
        </nav>
        """ % (href("/"), href("/new"), href("/settings"), href("/logout"))
        chrome_open = '<div class="shell"><header class="topbar"><a class="brand" href="%s"><div class="mark">续</div><div><strong>续费提醒</strong><span>服务器和域名到期看板</span></div></a>%s</header>' % (href("/"), nav)
        chrome_close = "</div>"
    else:
        chrome_open = '<div class="login-wrap">'
        chrome_close = "</div>"
    return """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s</title>
  <style>%s</style>
</head>
<body>
  %s
    %s
  %s
</body>
</html>
""" % (escape(title), CSS, chrome_open, body, chrome_close)


def flash_html(query):
    msg = (query.get("msg") or [""])[0]
    err = (query.get("err") or [""])[0]
    html = ""
    if msg:
        html += '<div class="flash ok">%s</div>' % escape(msg)
    if err:
        html += '<div class="flash err">%s</div>' % escape(err)
    return html


def board_page(store, query):
    items = list(store.get("resources") or [])
    items.sort(key=lambda item: (days_left(item["expires_on"]), item.get("name") or ""))
    soon = 0
    overdue = 0
    cards = []
    for item in items:
        left = days_left(item["expires_on"])
        status = status_of(left)
        if status == "soon":
            soon += 1
        elif status == "overdue":
            overdue += 1
        renew = item.get("renew_url") or ""
        renew_html = '<a class="btn secondary" href="%s" target="_blank" rel="noopener">续费入口</a>' % escape(renew) if renew else ""
        note = item.get("notes") or ""
        cards.append("""
        <article class="item">
          <div>
            <h3>%s</h3>
            <div class="muted">%s · %s%s</div>
          </div>
          <div>
            <div class="muted">到期日</div>
            <strong>%s</strong>
          </div>
          <div>
            <div class="days">%s<small>剩余天数</small></div>
            <span class="tag %s">%s</span>
          </div>
          <div class="actions">
            %s
            <a class="btn secondary" href="%s">编辑</a>
            <a class="btn" href="%s">已续费</a>
          </div>
        </article>
        """ % (
            escape(item.get("name") or ""),
            escape(type_label(item.get("type"))),
            escape(item.get("vendor") or "未填商家"),
            (" · " + escape(note)) if note else "",
            escape(item.get("expires_on") or ""),
            left,
            status,
            status_label(status),
            renew_html,
            href("/edit?id=" + item["id"]),
            href("/renew?id=" + item["id"]),
        ))
    mail_to = ((store.get("settings") or {}).get("mail_to") or "").strip()
    if mail_ready(store):
        mail_note = "每天 09:00 扫描，提醒发到 %s。" % mail_to
    else:
        mail_note = "邮件尚未配齐。看板可以先用，发信要到设置页补全。"
    listing = '<div class="empty">还没有资源。先新增一台服务器或一个域名。</div>' if not cards else '<div class="list">%s</div>' % "".join(cards)
    body = flash_html(query) + """
    <section class="hero">
      <div>
        <p class="eyebrow">到期看板</p>
        <h2>先看最近要续的</h2>
        <p class="muted">%s</p>
      </div>
      <a class="btn" href="%s">新增资源</a>
    </section>
    <section class="stats">
      <div class="stat"><span>全部资源</span><strong>%s</strong></div>
      <div class="stat"><span>30 天内到期</span><strong>%s</strong></div>
      <div class="stat"><span>已过期</span><strong>%s</strong></div>
    </section>
    %s
    """ % (escape(mail_note), href("/new"), len(items), soon, overdue, listing)
    return layout("到期看板", body)


def resource_form(item, action, title, query, csrf):
    item = item or {}
    body = flash_html(query) + """
    <section class="hero">
      <div>
        <p class="eyebrow">资源台账</p>
        <h2>%s</h2>
        <p class="muted">到期日先手填。续完后再回来改新日期。</p>
      </div>
    </section>
    <div class="card">
        <form method="post" action="%s">
        %s
        <input type="hidden" name="id" value="%s">
        <div class="grid-2">
          <div class="field"><label>名称</label><input name="name" required value="%s"></div>
          <div class="field"><label>类型</label>
            <select name="type">
              <option value="vps"%s>服务器</option>
              <option value="domain"%s>域名</option>
            </select>
          </div>
          <div class="field"><label>商家</label><input name="vendor" value="%s" placeholder="例如 阿里云、Contabo、火山引擎"></div>
          <div class="field"><label>到期日</label><input type="date" name="expires_on" required value="%s"></div>
        </div>
        <div class="field"><label>续费入口</label><input name="renew_url" value="%s" placeholder="https://"></div>
        <div class="field"><label>备注</label><textarea name="notes">%s</textarea></div>
        <p><button type="submit">保存</button> <a class="btn secondary" href="%s">返回</a></p>
      </form>
    </div>
    """ % (
        escape(title),
        href(action),
        csrf_input(csrf),
        escape(item.get("id") or ""),
        escape(item.get("name") or ""),
        " selected" if item.get("type") == "vps" else "",
        " selected" if item.get("type") == "domain" else "",
        escape(item.get("vendor") or ""),
        escape(item.get("expires_on") or ""),
        escape(item.get("renew_url") or ""),
        escape(item.get("notes") or ""),
        href("/"),
    )
    return layout(title, body)


def renew_page(item, query, csrf):
    left = days_left(item["expires_on"])
    body = flash_html(query) + """
    <section class="hero">
      <div>
        <p class="eyebrow">续期登记</p>
        <h2>%s</h2>
        <p class="muted">当前到期日 %s，剩余 %s 天。</p>
      </div>
    </section>
    <div class="card">
      <form method="post" action="%s">
        %s
        <input type="hidden" name="id" value="%s">
        <div class="field"><label>新到期日</label><input type="date" name="expires_on" required></div>
        <p><button type="submit">确认已续费</button> <a class="btn secondary" href="%s">返回</a></p>
      </form>
    </div>
    """ % (
        escape(item.get("name") or ""),
        escape(item.get("expires_on") or ""),
        left,
        href("/renew"),
        csrf_input(csrf),
        escape(item["id"]),
        href("/"),
    )
    return layout("已续费", body)


def settings_page(store, query, csrf):
    settings = store.get("settings") or {}
    logs = store.get("mail_log") or []
    log_html = "".join(
        "<li>%s · %s · %s</li>" % (
            escape(row.get("at") or ""),
            "成功" if row.get("ok") else "未发送",
            escape(row.get("message") or ""),
        )
        for row in logs[:8]
    ) or "<li class='muted'>还没有扫描记录</li>"
    key_hint = mask_secret(settings.get("resend_api_key") or "")
    mail_to = settings.get("mail_to") or ""
    body = flash_html(query) + """
    <section class="hero">
      <div>
        <p class="eyebrow">设置</p>
        <h2>发信和登录</h2>
        <p class="muted">提醒会发到下面这个邮箱。Key 只留在服务器本地。</p>
      </div>
    </section>
    <div class="card">
      <form method="post" action="%s">
        %s
        <div class="grid-2">
          <div class="field"><label>收件邮箱</label><input name="mail_to" value="%s" placeholder="name@example.com"></div>
          <div class="field"><label>Resend API Key</label><input name="resend_api_key" value="" placeholder="%s"></div>
        </div>
        <p class="muted">Key 留空表示不改现有值。不要把 Key 发到聊天里。</p>
        <div class="field"><label>当前密码</label><input type="password" name="current_password" placeholder="改密码时必填"></div>
        <div class="field"><label>新登录密码</label><input type="password" name="new_password" placeholder="至少 12 位，不改就留空"></div>
        <p><button type="submit">保存设置</button></p>
      </form>
    </div>
    <div class="card">
      <div class="actions" style="justify-content:flex-start">
        <form method="post" action="%s">%s<button type="submit">发送测试信</button></form>
        <form method="post" action="%s">%s<button class="secondary" type="submit">立即扫描一次</button></form>
      </div>
    </div>
    <div class="card">
      <h2 style="font-size:18px">最近记录</h2>
      <ul class="logs">%s</ul>
    </div>
    """ % (
        href("/settings"),
        csrf_input(csrf),
        escape(mail_to),
        escape(("当前：" + key_hint) if key_hint else "尚未填写"),
        href("/settings/test"),
        csrf_input(csrf),
        href("/settings/scan"),
        csrf_input(csrf),
        log_html,
    )
    return layout("设置", body)


def login_page(query, csrf):
    body = flash_html(query) + """
    <div class="card login-card">
      <p class="eyebrow">续费提醒</p>
      <h2>登录后查看到期看板</h2>
      <p class="muted">请使用账号和密码登录。连续输错会暂时锁定。</p>
      <form method="post" action="%s">
        %s
        <div class="field"><label>账号</label><input name="username" autocomplete="username" required></div>
        <div class="field"><label>登录密码</label><input type="password" name="password" autocomplete="current-password" required></div>
        <p><button type="submit">进入</button></p>
      </form>
    </div>
    """ % (href("/login"), csrf_input(csrf))
    return layout("登录", body, authed=False)


def find_resource(store, rid):
    for item in store.get("resources") or []:
        if item.get("id") == rid:
            return item
    return None


def read_form(handler):
    length = int(handler.headers.get("Content-Length") or 0)
    raw = handler.rfile.read(length) if length else b""
    parsed = parse_qs(raw.decode("utf-8"), keep_blank_values=True)
    form = {}
    for key, values in parsed.items():
        form[key] = values[0] if values else ""
    return form


class Handler(BaseHTTPRequestHandler):
    server_version = "RenewRemind/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.log_date_time_string(), fmt % args))

    def cookie_token(self):
        return parse_cookies(self.headers.get("Cookie")).get("remind_session")

    def is_authed(self):
        return session_ok(self.cookie_token())

    def send_security_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'")
        if request_is_https(self):
            self.send_header("Strict-Transport-Security", "max-age=31536000")

    def send_html(self, html, code=200, headers=None):
        data = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_security_headers()
        if headers:
            for key, value in headers:
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, path, cookie=None):
        self.send_response(303)
        self.send_header("Location", quote(href(path), safe="/?=&%"))
        self.send_security_headers()
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def enforce_https(self):
        if not BASE_PATH or request_is_https(self):
            return False
        if not PUBLIC_ORIGIN:
            return False
        target = PUBLIC_ORIGIN + href(self.path_only()[0])
        query = urlparse(self.path).query
        if query:
            target += "?" + query
        self.send_response(301)
        self.send_header("Location", target)
        self.end_headers()
        return True

    def current_csrf(self):
        return session_csrf(self.cookie_token())

    def csrf_ok(self, form):
        expect = self.current_csrf()
        got = form.get("csrf") or ""
        return bool(expect) and safe_equal(expect, got)

    def path_only(self):
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        if BASE_PATH and path.startswith(BASE_PATH):
            path = path[len(BASE_PATH):] or "/"
        return path, parse_qs(parsed.query)

    def require_auth(self):
        if self.is_authed():
            return True
        self.redirect("/login")
        return False

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if self.enforce_https():
            return
        path, query = self.path_only()
        if path == "/login":
            if self.is_authed():
                self.redirect("/")
                return
            self.send_html(login_page(query, new_login_csrf()))
            return
        if path == "/logout":
            drop_session(self.cookie_token())
            self.redirect("/login", cookie=session_cookie(self, "", 0))
            return
        if path == "/health":
            data = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(data)
            return
        if not self.require_auth():
            return
        with STORE_LOCK:
            store = load_store()
        if path == "/":
            self.send_html(board_page(store, query))
            return
        csrf = self.current_csrf()
        if path == "/new":
            self.send_html(resource_form(None, "/save", "新增资源", query, csrf))
            return
        if path == "/edit":
            item = find_resource(store, (query.get("id") or [""])[0])
            if not item:
                self.redirect("/?err=找不到这条资源")
                return
            self.send_html(resource_form(item, "/save", "编辑资源", query, csrf))
            return
        if path == "/renew":
            item = find_resource(store, (query.get("id") or [""])[0])
            if not item:
                self.redirect("/?err=找不到这条资源")
                return
            self.send_html(renew_page(item, query, csrf))
            return
        if path == "/settings":
            self.send_html(settings_page(store, query, csrf))
            return
        self.send_html(layout("未找到", "<div class='card'>页面不存在</div>"), 404)

    def do_POST(self):
        if self.enforce_https():
            return
        path, _query = self.path_only()
        form = read_form(self)
        if path == "/login":
            ip = client_ip(self)
            if login_blocked(ip):
                self.redirect("/login?err=尝试次数过多，请 15 分钟后再试")
                return
            if not login_csrf_ok(form.get("csrf") or ""):
                self.redirect("/login?err=登录已过期，请重试")
                return
            store = load_store()
            username = form.get("username") or ""
            password = form.get("password") or ""
            expect_user = store.get("username") or DEFAULT_USERNAME
            expect = store.get("password_hash") or ""
            salt = store.get("password_salt") or ""
            actual = hash_password(password, salt)
            if safe_equal(username, expect_user) and hmac.compare_digest(actual, expect):
                clear_login_fails(ip)
                token, _csrf = new_session()
                self.redirect("/", cookie=session_cookie(self, token))
            else:
                record_login_fail(ip)
                self.redirect("/login?err=账号或密码不对")
            return
        if not self.require_auth():
            return
        if not self.csrf_ok(form):
            self.redirect("/?err=页面已过期，请重试")
            return
        if path == "/save":
            self.save_resource(form)
            return
        if path == "/renew":
            self.renew_resource(form)
            return
        if path == "/settings":
            self.save_settings(form)
            return
        if path == "/settings/test":
            self.send_test_mail()
            return
        if path == "/settings/scan":
            result = run_scan(force=True)
            if result.get("mailed"):
                self.redirect("/settings?msg=已扫描并发送汇总邮件")
            elif result.get("reason") == "mail_unset":
                self.redirect("/settings?err=有到期事项，但邮件还没配置")
            elif result.get("sent") == 0:
                self.redirect("/settings?msg=已扫描，今天没有需要发出的提醒")
            else:
                self.redirect("/settings?err=扫描完成，但邮件没有发出")
            return
        self.redirect("/")

    def save_resource(self, form):
        name = (form.get("name") or "").strip()
        kind = form.get("type") or "vps"
        vendor = (form.get("vendor") or "").strip()
        expires_on = (form.get("expires_on") or "").strip()
        renew_url = (form.get("renew_url") or "").strip()
        notes = (form.get("notes") or "").strip()
        rid = (form.get("id") or "").strip()
        if kind not in ("vps", "domain"):
            self.redirect("/new?err=类型只能是服务器或域名")
            return
        try:
            parse_date(expires_on)
        except ValueError:
            self.redirect("/new?err=到期日格式不对")
            return
        if not name:
            self.redirect("/new?err=名称不能为空")
            return
        with STORE_LOCK:
            store = load_store()
            if rid:
                item = find_resource(store, rid)
                if not item:
                    self.redirect("/?err=找不到这条资源")
                    return
                old_expiry = item.get("expires_on")
                item.update({
                    "name": name,
                    "type": kind,
                    "vendor": vendor,
                    "expires_on": expires_on,
                    "renew_url": renew_url,
                    "notes": notes,
                })
                if old_expiry != expires_on:
                    item["reminder"] = {"expires_on": expires_on, "sent_points": []}
            else:
                store.setdefault("resources", []).append({
                    "id": secrets.token_hex(8),
                    "name": name,
                    "type": kind,
                    "vendor": vendor,
                    "expires_on": expires_on,
                    "renew_url": renew_url,
                    "notes": notes,
                    "reminder": {"expires_on": expires_on, "sent_points": []},
                })
            save_store(store)
        run_scan(force=True)
        self.redirect("/?msg=已保存")

    def renew_resource(self, form):
        rid = (form.get("id") or "").strip()
        expires_on = (form.get("expires_on") or "").strip()
        try:
            parse_date(expires_on)
        except ValueError:
            self.redirect("/renew?id=%s&err=到期日格式不对" % rid)
            return
        with STORE_LOCK:
            store = load_store()
            item = find_resource(store, rid)
            if not item:
                self.redirect("/?err=找不到这条资源")
                return
            item["expires_on"] = expires_on
            item["reminder"] = {"expires_on": expires_on, "sent_points": []}
            save_store(store)
        run_scan(force=True)
        self.redirect("/?msg=已登记续费")

    def save_settings(self, form):
        mail_to = (form.get("mail_to") or "").strip()
        api_key = (form.get("resend_api_key") or "").strip()
        current_password = form.get("current_password") or ""
        new_password = form.get("new_password") or ""
        with STORE_LOCK:
            store = load_store()
            settings = store.setdefault("settings", {})
            settings["mail_to"] = mail_to
            if api_key:
                settings["resend_api_key"] = api_key
            if new_password:
                salt = store.get("password_salt") or ""
                current_hash = hash_password(current_password, salt)
                if not hmac.compare_digest(current_hash, store.get("password_hash") or ""):
                    self.redirect("/settings?err=当前密码不对")
                    return
                if not password_strong_enough(new_password):
                    self.redirect("/settings?err=新密码至少 12 位，并包含大小写、数字、符号中的三类")
                    return
                new_salt = secrets.token_hex(16)
                store["password_salt"] = new_salt
                store["password_hash"] = hash_password(new_password, new_salt)
            save_store(store)
        self.redirect("/settings?msg=设置已保存")

    def send_test_mail(self):
        with STORE_LOCK:
            store = load_store()
            try:
                send_resend(store, "续费提醒测试信", "这是一封测试信。收到就说明发信配置可用。")
                append_mail_log(store, True, "测试信已发送")
                save_store(store)
                self.redirect("/settings?msg=测试信已发送")
            except Exception as exc:
                append_mail_log(store, False, "测试信失败：%s" % exc)
                save_store(store)
                self.redirect("/settings?err=测试信失败")


def main():
    load_store()
    worker = threading.Thread(target=scheduler_loop)
    worker.daemon = True
    worker.start()
    try:
        maybe_scan()
    except Exception:
        traceback.print_exc()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("renew-remind listening on http://%s:%s%s" % (HOST, PORT, BASE_PATH or "/"))
    if os.path.isfile(PASSWORD_NOTE_PATH):
        print("initial password file: %s" % PASSWORD_NOTE_PATH)
    server.serve_forever()


if __name__ == "__main__":
    main()
