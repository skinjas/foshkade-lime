#!/usr/bin/env python3
"""
FoshKade (فحش‌کده لیمو 🍋) - Single-file Flask application
Anonymous insult wall. Optimized for Railway (one volume).
"""

import os
import sqlite3
import secrets
import string
import hmac
import time
from datetime import datetime, timedelta
from functools import wraps
from flask import (
    Flask, request, render_template_string, redirect, url_for,
    session, flash, g, jsonify, abort
)
from werkzeug.security import generate_password_hash, check_password_hash

# ---------------------------------------------------------------------------
# Config – minimal env vars for Railway
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)

# Only this should be set as a volume on Railway
DATABASE = os.environ.get("DATABASE_PATH", "foshkade.db")
# Create the parent directory when DATABASE_PATH points to a mounted volume
# (e.g. /data/foshkade.db on Railway).
if DATABASE != ":memory:":
    os.makedirs(os.path.dirname(os.path.abspath(DATABASE)), exist_ok=True)
RATE_LIMIT_SECONDS = 20

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS kades (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            bio TEXT DEFAULT '',
            owner_password_hash TEXT NOT NULL,
            theme TEXT DEFAULT 'wall',
            avatar TEXT DEFAULT 'skull',
            is_paused INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kade_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            category TEXT DEFAULT 'classic',
            sticker TEXT DEFAULT '🔥',
            fake_name TEXT DEFAULT '',
            is_pinned INTEGER DEFAULT 0,
            is_archived INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (kade_id) REFERENCES kades(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS rate_limits (
            ip TEXT NOT NULL,
            kade_code TEXT NOT NULL,
            last_sent TEXT NOT NULL,
            PRIMARY KEY (ip, kade_code)
        );

        CREATE TABLE IF NOT EXISTS admin_login_guards (
            ip TEXT PRIMARY KEY,
            failure_count INTEGER NOT NULL DEFAULT 0,
            blocked_until TEXT DEFAULT NULL
        );

        CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_messages_kade ON messages(kade_id);
        CREATE INDEX IF NOT EXISTS idx_kades_code ON kades(code);
    """)
    # Initialize the admin password once in the same SQLite database as all
    # kades and messages. It is stored only as a Werkzeug password hash.
    admin_row = db.execute(
        "SELECT value FROM app_settings WHERE key = ?", ("admin_password_hash",)
    ).fetchone()
    if not admin_row:
        db.execute(
            "INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)",
            ("admin_password_hash", generate_password_hash("admin123"))
        )
        db.execute(
            "INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)",
            ("admin_password_changed", "0")
        )
    else:
        db.execute(
            "INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)",
            ("admin_password_changed", "0")
        )
    db.commit()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def generate_code(length=6):
    alphabet = string.ascii_uppercase + string.digits
    while True:
        code = "".join(secrets.choice(alphabet) for _ in range(length))
        if not get_db().execute("SELECT 1 FROM kades WHERE code = ?", (code,)).fetchone():
            return code

def hash_password(password: str) -> str:
    return generate_password_hash(password)

def verify_password(password_hash: str, password: str) -> bool:
    return check_password_hash(password_hash, password)

def get_admin_password_hash() -> str:
    row = get_db().execute(
        "SELECT value FROM app_settings WHERE key = ?", ("admin_password_hash",)
    ).fetchone()
    return row["value"] if row else ""

def get_admin_password_changed() -> bool:
    row = get_db().execute(
        "SELECT value FROM app_settings WHERE key = ?", ("admin_password_changed",)
    ).fetchone()
    return bool(row and row["value"] == "1")

def save_admin_password(password: str) -> None:
    db = get_db()
    db.execute(
        "INSERT INTO app_settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        ("admin_password_hash", generate_password_hash(password))
    )
    db.execute(
        "INSERT INTO app_settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        ("admin_password_changed", "1")
    )
    db.commit()

def get_client_ip():
    if request.headers.get("X-Forwarded-For"):
        return request.headers.get("X-Forwarded-For").split(",")[0].strip()
    return request.remote_addr or "0.0.0.0"

def check_rate_limit(kade_code: str) -> bool:
    ip = get_client_ip()
    db = get_db()
    row = db.execute(
        "SELECT last_sent FROM rate_limits WHERE ip = ? AND kade_code = ?",
        (ip, kade_code)
    ).fetchone()
    now = datetime.utcnow()
    if row:
        last = datetime.fromisoformat(row["last_sent"])
        if (now - last).total_seconds() < RATE_LIMIT_SECONDS:
            return False
    db.execute(
        """
        INSERT INTO rate_limits (ip, kade_code, last_sent)
        VALUES (?, ?, ?)
        ON CONFLICT(ip, kade_code) DO UPDATE SET last_sent = excluded.last_sent
        """,
        (ip, kade_code, now.isoformat())
    )
    db.commit()
    return True

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "kade_id" not in session:
            flash("اول وارد کده‌ات شو 🔥", "error")
            return redirect(url_for("home"))
        return f(*args, **kwargs)
    return decorated


ADMIN_SESSION_MAX_AGE = 12 * 60 * 60  # 12 hours

def admin_session_valid() -> bool:
    """Return True only for a recent admin login in this signed session."""
    if not session.get("admin_authenticated"):
        return False
    try:
        login_at = float(session.get("admin_login_at", 0))
    except (TypeError, ValueError):
        login_at = 0
    if not login_at or time.time() - login_at > ADMIN_SESSION_MAX_AGE:
        session.pop("admin_authenticated", None)
        session.pop("admin_login_at", None)
        session.pop("admin_csrf", None)
        return False
    return True

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not admin_session_valid():
            return redirect(url_for("admin_panel"))
        return f(*args, **kwargs)
    return decorated

# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------
STICKERS = [
    "🔥", "💀", "😤", "🤬", "😈", "🖤", "💣", "🩸", "🪓", "🗡️",
    "🤡", "💩", "🤢", "🤮", "💢", "⚡", "🌪️", "🪦", "👻", "🐺",
    "🐍", "🦂", "🦇", "🕷️", "🔪", "💥", "🕳️", "🧱", "🚬", "🦴",
    "👹", "👺", "👿", "🎭", "🗯️", "📣", "🚨", "⚠️", "🔒", "🏴"
]

CATEGORIES = {
    "classic": "فحش کلاسیک",
    "roast": "روست خلاق",
    "passive": "منفعل-تهاجمی",
    "meme": "میم استایل"
}

# Theme keys from earlier releases are intentionally retained so existing kades
# keep their selected look after an update. New themes are additive.
THEMES = {
    "wall": "گرافیتی شهری",
    "dumpster": "شعله‌ی آتش",
    "bag": "آرنای نئون",
    "tree": "جنگل مه‌آلود",
    "aurora": "شفق قطبی",
    "ocean": "اقیانوس عمیق",
    "sunset": "غروب کویری",
    "lavender": "کهکشان بنفش",
    "rose": "رز مخملی",
    "noir": "مینیمال ذغالی"
}

THEME_ICONS = {
    "wall": "🧱", "dumpster": "🔥", "bag": "🥊", "tree": "🌲",
    "aurora": "🌌", "ocean": "🌊", "sunset": "🌅", "lavender": "🔮",
    "rose": "🌹", "noir": "🌑"
}

AVATARS = {
    "skull": "💀 جمجمه",
    "mask": "🎭 ماسک",
    "angry": "😤 عصبانی",
    "demon": "😈 شیطان",
    "clown": "🤡 دلقک"
}

# ---------------------------------------------------------------------------
# Styles – Soft Glass + iPhone-like
# ---------------------------------------------------------------------------
BASE_STYLE = """
@import url('https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;600;700;800&display=swap');

:root {
    --bg: #070708;
    --surface: rgba(255,255,255,0.045);
    --surface-2: rgba(255,255,255,0.07);
    --border: rgba(255,255,255,0.09);
    --red: #ff3b3b;
    --red-soft: #ff5c5c;
    --green: #34d399;
    --neon: #ff2d95;
    --text: #f2f2f2;
    --muted: #8b8b93;
    --glass: rgba(20,20,24,0.55);
}

* { box-sizing: border-box; margin: 0; padding: 0; }

body {
    font-family: 'Vazirmatn', system-ui, -apple-system, sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    line-height: 1.55;
    direction: rtl;
    -webkit-font-smoothing: antialiased;
    background-image:
        radial-gradient(ellipse 80% 50% at 50% -20%, rgba(255,45,90,0.12), transparent),
        radial-gradient(ellipse 60% 40% at 100% 100%, rgba(52,211,153,0.06), transparent);
}

a { color: var(--green); text-decoration: none; }

.container {
    max-width: 440px;
    margin: 0 auto;
    padding: 1.1rem 1rem 3rem;
}

/* Glass card */
.card {
    background: var(--glass);
    backdrop-filter: blur(24px);
    -webkit-backdrop-filter: blur(24px);
    border: 1px solid var(--border);
    border-radius: 22px;
    padding: 1.35rem;
    margin-bottom: 1rem;
    box-shadow: 0 8px 32px rgba(0,0,0,0.35);
}

/* Buttons – soft glass */
.btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 0.4rem;
    background: linear-gradient(135deg, rgba(255,59,59,0.85), rgba(255,45,90,0.75));
    color: white;
    border: 1px solid rgba(255,255,255,0.12);
    padding: 0.85rem 1.35rem;
    border-radius: 16px;
    font-weight: 700;
    font-size: 0.95rem;
    cursor: pointer;
    transition: all 0.22s cubic-bezier(0.25, 0.8, 0.25, 1);
    box-shadow: 0 4px 20px rgba(255,59,59,0.25);
    font-family: inherit;
}
.btn:hover, .btn:active {
    transform: scale(1.03);
    box-shadow: 0 6px 28px rgba(255,59,59,0.4);
}
.btn-green {
    background: linear-gradient(135deg, rgba(52,211,153,0.9), rgba(16,185,129,0.8));
    box-shadow: 0 4px 20px rgba(52,211,153,0.25);
    color: #04140c;
}
.btn-outline {
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.15);
    color: var(--text);
    box-shadow: none;
}
.btn-outline:hover {
    background: rgba(255,255,255,0.09);
    border-color: rgba(255,255,255,0.25);
}
.btn-sm {
    padding: 0.45rem 0.85rem;
    font-size: 0.8rem;
    border-radius: 12px;
}
.btn-full { width: 100%; }

input, textarea, select {
    width: 100%;
    background: rgba(0,0,0,0.35);
    border: 1px solid rgba(255,255,255,0.1);
    color: var(--text);
    padding: 0.85rem 1rem;
    border-radius: 14px;
    font-size: 1rem;
    margin-top: 0.35rem;
    font-family: inherit;
    transition: border-color 0.2s;
}
input:focus, textarea:focus, select:focus {
    outline: none;
    border-color: rgba(255,59,59,0.5);
    background: rgba(0,0,0,0.45);
}
textarea { min-height: 120px; resize: vertical; }

label {
    display: block;
    margin-top: 1rem;
    font-size: 0.82rem;
    color: var(--muted);
    font-weight: 500;
}

.flash {
    padding: 0.9rem 1.1rem;
    border-radius: 16px;
    margin-bottom: 1rem;
    font-weight: 600;
    font-size: 0.92rem;
    backdrop-filter: blur(12px);
}
.flash.error {
    background: rgba(255,59,59,0.12);
    border: 1px solid rgba(255,59,59,0.3);
    color: #ffb3b3;
}
.flash.success {
    background: rgba(52,211,153,0.12);
    border: 1px solid rgba(52,211,153,0.3);
    color: #a7f3d0;
}

/* Header */
.header {
    text-align: center;
    padding: 1.8rem 0 1.2rem;
}
.logo {
    font-size: 2.1rem;
    font-weight: 800;
    letter-spacing: -0.5px;
    background: linear-gradient(120deg, #ff3b3b, #ff2d95, #ff6b6b);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    background-clip: text;
}
.tagline {
    color: var(--muted);
    font-size: 0.9rem;
    margin-top: 0.4rem;
    font-weight: 500;
}
.avatar-big {
    font-size: 3.2rem;
    margin-bottom: 0.3rem;
    filter: drop-shadow(0 4px 12px rgba(0,0,0,0.4));
}

/* Stats */
.stats {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 0.7rem;
    margin: 0.8rem 0 1.1rem;
}
.stat {
    background: var(--surface);
    border: 1px solid var(--border);
    padding: 0.9rem;
    border-radius: 16px;
    text-align: center;
}
.stat strong {
    display: block;
    font-size: 1.55rem;
    color: var(--red-soft);
    font-weight: 800;
}
.stat span {
    font-size: 0.78rem;
    color: var(--muted);
}

/* Stickers */
.sticker-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(52px, 1fr));
    gap: 0.45rem;
    margin-top: 0.6rem;
}
.sticker-btn {
    font-size: 1.55rem;
    background: rgba(255,255,255,0.04);
    border: 2px solid transparent;
    border-radius: 14px;
    padding: 0.5rem;
    cursor: pointer;
    transition: all 0.18s;
}
.sticker-btn.selected {
    border-color: var(--red);
    background: rgba(255,59,59,0.15);
    transform: scale(1.08);
}

/* Messages */
.message-card {
    background: rgba(255,255,255,0.035);
    border: 1px solid rgba(255,255,255,0.07);
    border-right: 3px solid var(--red);
    padding: 1.05rem;
    border-radius: 18px;
    margin-bottom: 0.75rem;
    position: relative;
    animation: slam 0.4s cubic-bezier(0.22, 1, 0.36, 1);
}
.message-card.pinned {
    border-right-color: var(--green);
    background: rgba(52,211,153,0.05);
}
@keyframes slam {
    0% { transform: scale(1.06) translateY(-8px); opacity: 0; }
    100% { transform: scale(1) translateY(0); opacity: 1; }
}

.share-box {
    background: rgba(0,0,0,0.3);
    padding: 0.7rem;
    border-radius: 14px;
    display: flex;
    gap: 0.5rem;
    align-items: center;
}
.share-box input {
    flex: 1;
    margin: 0;
    font-size: 0.85rem;
    padding: 0.7rem 0.8rem;
}

.footer {
    text-align: center;
    color: #555;
    font-size: 0.78rem;
    padding: 2.2rem 0 1rem;
}

.filter-bar {
    display: flex;
    gap: 0.45rem;
    margin-bottom: 1rem;
    overflow-x: auto;
    padding-bottom: 0.3rem;
}
.filter-btn {
    padding: 0.45rem 0.9rem;
    border-radius: 20px;
    font-size: 0.8rem;
    font-weight: 600;
    background: rgba(255,255,255,0.05);
    border: 1px solid rgba(255,255,255,0.1);
    color: var(--muted);
    white-space: nowrap;
    cursor: pointer;
}
.filter-btn.active {
    background: rgba(255,59,59,0.2);
    border-color: rgba(255,59,59,0.4);
    color: #ffb3b3;
}

.empty-state {
    text-align: center;
    padding: 2.5rem 1rem;
    color: #555;
}
.empty-state .icon { font-size: 2.8rem; margin-bottom: 0.6rem; opacity: 0.5; }

.action-row {
    display: flex;
    gap: 0.45rem;
    flex-wrap: wrap;
    margin-top: 0.7rem;
}
/* FoshKade 2.0 — refined iOS-inspired responsive system */
:root{color-scheme:dark;--bg:#090b12;--line:rgba(255,255,255,.085);--ink:#f5f6fb;--sub:#9ba2b5;--accent:#ff526b;--mint:#74e4c0}
html{scroll-behavior:smooth}
body{background:radial-gradient(ellipse at 12% 0%,rgba(255,82,107,.16),transparent 36rem),radial-gradient(ellipse at 92% 35%,rgba(111,92,255,.10),transparent 34rem),#090b12;color:var(--ink);font-size:15px}
.container{width:min(100% - 32px,980px);max-width:980px;padding:28px 0 56px}
.header{padding:34px 0 25px}
.logo{font-size:clamp(2.25rem,6vw,3.5rem);letter-spacing:-1.8px;line-height:1.3;background:linear-gradient(120deg,#ff6b7e 5%,#ff9a7a 48%,#c5a4ff 100%);-webkit-background-clip:text;background-clip:text}
.tagline{color:#a7adbf;font-size:.96rem;margin-top:8px}
.card{background:linear-gradient(145deg,rgba(26,30,44,.92),rgba(17,20,31,.88));border:1px solid var(--line);border-radius:25px;padding:clamp(20px,3vw,30px);margin-bottom:17px;box-shadow:0 18px 55px rgba(0,0,0,.24),inset 0 1px rgba(255,255,255,.035);backdrop-filter:blur(22px)}
label{color:#b5bbca;font-size:.84rem;font-weight:650;margin-top:19px}
input,textarea,select{background:rgba(7,10,18,.68);border:1px solid rgba(255,255,255,.10);border-radius:15px;padding:14px 16px;color:var(--ink);min-height:49px;font-size:.94rem;margin-top:8px}
input::placeholder,textarea::placeholder{color:#687086}
input:focus,textarea:focus,select:focus{outline:none;border-color:rgba(255,105,125,.72);box-shadow:0 0 0 4px rgba(255,82,107,.11);background:#0d111c}
textarea{min-height:145px;line-height:1.8}
.btn{border:0;border-radius:15px;min-height:47px;padding:12px 19px;background:linear-gradient(135deg,#ff526b,#ff765f);box-shadow:0 9px 25px rgba(255,82,107,.2);font-weight:750;transition:transform .18s ease,filter .18s ease}
.btn:hover{transform:translateY(-2px);filter:brightness(1.07)}
.btn:active{transform:scale(.98)}
.btn-green{background:linear-gradient(135deg,#7ce8c4,#45cfa8);color:#09231b;box-shadow:0 9px 25px rgba(69,207,168,.16)}
.btn-outline{background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.105);color:#e8eaf2;box-shadow:none}
.btn-outline:hover{background:rgba(255,255,255,.09);border-color:rgba(255,255,255,.2)}
.btn-sm{min-height:37px;padding:8px 13px;border-radius:12px}
.flash{border-radius:16px;padding:13px 16px}
.flash.success{color:#a6f4d8;background:rgba(52,211,153,.09);border-color:rgba(52,211,153,.22)}
.flash.error{color:#ffb4bf;background:rgba(255,82,107,.09);border-color:rgba(255,82,107,.22)}
.stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:0 0 17px}
.stat{background:linear-gradient(145deg,rgba(255,255,255,.065),rgba(255,255,255,.025));border:1px solid var(--line);border-radius:20px;padding:18px}
.stat strong{color:#ff8290;font-size:clamp(1.6rem,4vw,2.15rem)}
.stat span{color:#a4aabd}
.avatar-big{font-size:3.5rem;margin-bottom:10px}
.share-box{background:rgba(5,8,15,.56);border:1px solid var(--line);border-radius:16px;padding:7px}
.share-box input{background:transparent;border:0;box-shadow:none;min-width:0}
.filter-bar{gap:8px;padding:5px 0 12px}
.filter-btn{padding:9px 16px;border:1px solid var(--line);background:rgba(255,255,255,.045);border-radius:13px;color:#aeb4c5}
.filter-btn.active{background:rgba(255,82,107,.14);color:#ffabb5;border-color:rgba(255,82,107,.35)}
.message-card{background:linear-gradient(145deg,rgba(26,30,44,.9),rgba(16,19,29,.88));border:1px solid var(--line);border-right:3px solid var(--accent);border-radius:20px;padding:18px 19px;margin-bottom:12px;box-shadow:0 9px 26px rgba(0,0,0,.15)}
.message-card.pinned{border-right-color:var(--mint);background:linear-gradient(145deg,rgba(29,54,51,.55),rgba(16,24,30,.9))}
.message-card .action-row{padding-top:12px;border-top:1px solid rgba(255,255,255,.065)}
.message-card .action-row form{margin:0}
.sticker-grid{grid-template-columns:repeat(auto-fill,minmax(48px,1fr));gap:8px}
.sticker-btn{border:1px solid rgba(255,255,255,.075);background:rgba(255,255,255,.045);border-radius:14px}
.sticker-btn:hover{background:rgba(255,255,255,.09)}
.sticker-btn.selected{border-color:var(--accent);background:rgba(255,82,107,.15);box-shadow:0 0 0 3px rgba(255,82,107,.08);transform:translateY(-2px)}
.empty-state{border:1px dashed rgba(255,255,255,.13);border-radius:20px;background:rgba(255,255,255,.025);color:#a2a9bb}
.footer{color:#697187;padding-top:35px}
.search-wrap{position:relative;margin:0 0 14px}
.search-wrap input{margin:0;padding-right:44px}
.search-wrap:before{content:"⌕";position:absolute;right:16px;top:6px;z-index:1;font-size:1.6rem;color:#8790a5}
.char-row{display:flex;justify-content:space-between;gap:10px;color:#858da2;font-size:.76rem;margin-top:7px}
.toast{position:fixed;bottom:22px;left:50%;transform:translate(-50%,18px);opacity:0;pointer-events:none;z-index:50;padding:12px 18px;border:1px solid rgba(116,228,192,.25);border-radius:14px;color:#c7ffeb;background:rgba(18,35,33,.94);box-shadow:0 12px 35px #0008;transition:.25s ease;font-size:.88rem}
.toast.show{opacity:1;transform:translate(-50%,0)}
@media(min-width:760px){.container{padding-top:38px}body:has(.stats) .container{max-width:880px}body:has(.stats) .header{text-align:right;padding:20px 4px 28px}body:has(.stats) .stats{grid-template-columns:repeat(2,minmax(0,190px))}body:has(.stats) .card{padding:23px 26px}body:has(.stats) .message-card{padding:21px 24px}}
@media(max-width:520px){.container{width:calc(100% - 24px);padding-top:12px}.header{padding:25px 0 19px}.card{padding:19px;border-radius:21px}.btn{min-height:45px}.share-box{gap:3px}.share-box .btn{padding:8px 11px}.message-card{padding:15px}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;animation:none!important;transition:none!important}}

"""

BASE_STYLE += r"""

/* Theme engine: one selected kade theme controls the complete public and owner UI. */
body.themed-app{position:relative;isolation:isolate;min-height:100vh;overflow-x:hidden;background:radial-gradient(ellipse at 12% 0%,var(--theme-glow),transparent 39rem),radial-gradient(ellipse at 92% 72%,var(--theme-glow-2),transparent 35rem),var(--theme-bg);color:var(--theme-ink);transition:background .45s ease,color .35s ease}
body.themed-app:before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;opacity:.3;background-image:var(--theme-pattern);background-size:var(--theme-pattern-size,auto)}
body.theme-wall{--theme-bg:#10141c;--theme-ink:#f4f5f7;--theme-muted:#a2aab8;--theme-accent:#ff765f;--theme-accent-2:#e44e4e;--theme-glow:rgba(255,104,83,.20);--theme-glow-2:rgba(130,153,180,.13);--theme-line:rgba(255,255,255,.12);--theme-card:rgba(28,34,45,.88);--theme-bg: #10141c;--theme-pattern:linear-gradient(0deg,transparent 96%,rgba(255,255,255,.045) 97%),linear-gradient(90deg,transparent 96%,rgba(255,255,255,.035) 97%);--theme-pattern-size:46px 28px}
body.theme-dumpster{--theme-bg:#130e0a;--theme-ink:#fff5e9;--theme-muted:#c5a58b;--theme-accent:#ff9b36;--theme-accent-2:#f04b22;--theme-glow:rgba(255,110,24,.22);--theme-glow-2:rgba(255,190,69,.10);--theme-line:rgba(255,174,89,.18);--theme-card:rgba(42,25,17,.88);--theme-pattern:radial-gradient(ellipse at 20% 90%,rgba(255,115,22,.12),transparent 42%),radial-gradient(ellipse at 70% 15%,rgba(255,195,74,.08),transparent 35%);--theme-pattern-size:auto}
body.theme-bag{--theme-bg:#0b1019;--theme-ink:#f1f6ff;--theme-muted:#9caec4;--theme-accent:#ff4968;--theme-accent-2:#d81d52;--theme-glow:rgba(255,50,95,.21);--theme-glow-2:rgba(52,144,220,.14);--theme-line:rgba(255,255,255,.12);--theme-card:rgba(19,28,42,.9);--theme-pattern:repeating-linear-gradient(135deg,transparent 0 28px,rgba(255,255,255,.025) 29px 30px),radial-gradient(circle at 80% 18%,rgba(255,60,99,.12),transparent 34%);--theme-pattern-size:auto}
body.theme-tree{--theme-bg:#09140f;--theme-ink:#eff8ee;--theme-muted:#9eb6a2;--theme-accent:#79df9a;--theme-accent-2:#37ae75;--theme-glow:rgba(70,186,111,.20);--theme-glow-2:rgba(184,210,105,.10);--theme-line:rgba(158,226,170,.14);--theme-card:rgba(17,39,28,.88);--theme-pattern:radial-gradient(ellipse at 15% 15%,rgba(94,178,104,.13),transparent 34%),radial-gradient(ellipse at 88% 82%,rgba(162,190,91,.10),transparent 38%);--theme-pattern-size:auto}
body.themed-app .container{position:relative;z-index:1;width:min(100% - 36px,1050px);max-width:1050px;padding:24px 0 60px}
body.themed-app .container .header{text-align:right;padding:20px 4px 25px}
body.themed-app .container .logo{background:linear-gradient(120deg,var(--theme-accent),var(--theme-ink));-webkit-background-clip:text;background-clip:text}
body.themed-app .container .tagline,body.themed-app .muted{color:var(--theme-muted)}
body.themed-app .card{background:linear-gradient(145deg,var(--theme-card),rgba(9,13,18,.78));border:1px solid var(--theme-line);box-shadow:0 22px 65px rgba(0,0,0,.25),inset 0 1px rgba(255,255,255,.045);backdrop-filter:blur(24px)}
body.themed-app input,body.themed-app textarea,body.themed-app select{background:rgba(4,8,12,.48);border-color:var(--theme-line);color:var(--theme-ink)}
body.themed-app input:focus,body.themed-app textarea:focus,body.themed-app select:focus{border-color:var(--theme-accent);box-shadow:0 0 0 4px color-mix(in srgb,var(--theme-accent) 16%,transparent)}
body.themed-app .btn:not(.btn-outline){background:linear-gradient(135deg,var(--theme-accent),var(--theme-accent-2));color:#fff;box-shadow:0 10px 28px color-mix(in srgb,var(--theme-accent) 25%,transparent)}
body.theme-tree.themed-app .btn:not(.btn-outline){color:#07150c}
body.themed-app .btn-outline{border-color:var(--theme-line);background:rgba(255,255,255,.045);color:var(--theme-ink)}
body.themed-app .stat{background:linear-gradient(145deg,rgba(255,255,255,.075),rgba(255,255,255,.025));border-color:var(--theme-line)}
body.themed-app .stat strong{color:var(--theme-accent)}
body.themed-app .message-card{background:linear-gradient(145deg,color-mix(in srgb,var(--theme-card) 90%,white 3%),rgba(8,12,17,.8));border-color:var(--theme-line);border-right-color:var(--theme-accent)}
body.themed-app .message-card.pinned{border-right-color:var(--theme-accent-2);background:color-mix(in srgb,var(--theme-card) 90%,var(--theme-accent) 8%)}
body.themed-app .filter-btn.active,body.themed-app .sticker-btn.selected{background:color-mix(in srgb,var(--theme-accent) 18%,transparent);border-color:var(--theme-accent);color:var(--theme-ink)}
body.themed-app .share-box{background:rgba(2,6,9,.45);border-color:var(--theme-line)}
body.themed-app .footer{color:var(--theme-muted)}
.app-page{position:relative;z-index:1;width:min(100% - 36px,1050px);margin:0 auto;padding:20px 0 58px}
.app-topbar{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:12px 17px;border:1px solid var(--theme-line);border-radius:19px;background:rgba(10,15,18,.48);backdrop-filter:blur(20px);box-shadow:0 12px 36px rgba(0,0,0,.15)}
.app-brand{display:inline-flex;align-items:center;gap:9px;color:var(--theme-ink);font-weight:850;font-size:.92rem}
.app-brand-mark{width:34px;height:34px;display:grid;place-items:center;border-radius:12px;background:color-mix(in srgb,var(--theme-accent) 15%,transparent);border:1px solid var(--theme-line);font-size:1.15rem}
.theme-chip,.status-chip{display:inline-flex;align-items:center;gap:7px;padding:7px 11px;border:1px solid var(--theme-line);border-radius:999px;background:rgba(255,255,255,.045);font-size:.72rem;color:var(--theme-muted)}
.theme-chip i,.status-chip i{width:7px;height:7px;border-radius:50%;background:var(--theme-accent);box-shadow:0 0 13px var(--theme-accent)}
.app-hero{position:relative;overflow:hidden;display:flex;align-items:center;gap:20px;margin:18px 0;padding:25px 28px;border-radius:25px;border:1px solid var(--theme-line);background:linear-gradient(115deg,color-mix(in srgb,var(--theme-card) 88%,var(--theme-accent) 7%),rgba(9,14,18,.8));box-shadow:0 24px 65px rgba(0,0,0,.20)}
.app-hero:after{content:"";position:absolute;width:260px;height:260px;left:-90px;top:-145px;border-radius:50%;background:var(--theme-glow);filter:blur(12px);pointer-events:none}
.app-avatar{flex:0 0 72px;width:72px;height:72px;display:grid;place-items:center;border-radius:23px;background:color-mix(in srgb,var(--theme-accent) 13%,transparent);border:1px solid var(--theme-line);font-size:2.5rem;box-shadow:0 12px 32px rgba(0,0,0,.16);animation:themeAvatarFloat 5s ease-in-out infinite}
@keyframes themeAvatarFloat{0%,100%{transform:translateY(0) rotate(-3deg)}50%{transform:translateY(-5px) rotate(3deg)}}
.app-hero-copy{position:relative;z-index:1;flex:1;min-width:0}.app-kicker{font-size:.72rem;font-weight:800;color:var(--theme-accent);letter-spacing:.02em}.app-hero h1{font-size:clamp(1.45rem,4vw,2.2rem);line-height:1.45;margin:3px 0 4px;overflow-wrap:anywhere}.app-hero p{font-size:.82rem;color:var(--theme-muted);line-height:1.9}
.app-hero-side{position:relative;z-index:1;display:flex;flex-direction:column;align-items:flex-end;gap:8px}
.public-grid{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(230px,.75fr);gap:16px;align-items:start}
.send-card{padding:clamp(20px,3vw,30px)!important}.send-card-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:13px}.send-card-head h2{font-size:1.1rem}.send-card-head span{font-size:.7rem;color:var(--theme-muted)}
.side-panel{padding:22px;border-radius:22px;border:1px solid var(--theme-line);background:rgba(255,255,255,.035);backdrop-filter:blur(18px)}.side-panel h3{font-size:.95rem;margin-bottom:9px}.side-panel p{font-size:.77rem;color:var(--theme-muted);line-height:2}.side-feature{display:flex;gap:10px;align-items:center;padding:12px 0;border-top:1px solid var(--theme-line);font-size:.77rem;color:var(--theme-muted)}.side-feature b{color:var(--theme-ink);font-weight:700}.side-icon{width:33px;height:33px;flex:0 0 33px;display:grid;place-items:center;border-radius:11px;background:color-mix(in srgb,var(--theme-accent) 13%,transparent);font-size:1rem}
.dashboard-hero{margin-bottom:17px}.dashboard-hero .app-avatar{flex-basis:64px;width:64px;height:64px;font-size:2.15rem}.dashboard-hero .app-hero-side{margin-right:auto;align-items:flex-end}.dashboard-quick-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}.dashboard-layout{display:grid;grid-template-columns:minmax(0,1fr);gap:15px}.dashboard-section-title{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:20px 2px 12px}.dashboard-section-title h2{font-size:1.05rem}.dashboard-section-title p{font-size:.74rem;color:var(--theme-muted)}.dashboard-toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:8px}.dashboard-toolbar form{margin:0;flex:1;min-width:150px}.dashboard-toolbar>a{flex:1;min-width:110px}.dashboard-link-card{margin-bottom:15px}.dashboard-link-card h3{font-size:.92rem;margin-bottom:11px}.dashboard-link-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}.dashboard-link-actions>*{flex:1;text-align:center}.message-empty{padding:35px 18px;text-align:center;border:1px dashed var(--theme-line);border-radius:20px;color:var(--theme-muted);background:rgba(255,255,255,.025)}.message-empty .empty-emoji{font-size:2.5rem;margin-bottom:9px}
.theme-live-preview{--preview-accent:#ff765f;--preview-bg:#171c26;position:relative;overflow:hidden;margin-top:12px;padding:14px 15px;border:1px solid rgba(255,255,255,.13);border-radius:16px;background:linear-gradient(130deg,var(--preview-bg),rgba(5,9,13,.92));transition:background .35s,border-color .35s,box-shadow .35s}.theme-live-preview[data-theme="wall"]{--preview-accent:#ff765f;--preview-bg:#202735}.theme-live-preview[data-theme="dumpster"]{--preview-accent:#ff9b36;--preview-bg:#382014}.theme-live-preview[data-theme="bag"]{--preview-accent:#ff4968;--preview-bg:#151f30}.theme-live-preview[data-theme="tree"]{--preview-accent:#79df9a;--preview-bg:#102b1d}.theme-preview-top{display:flex;align-items:center;gap:8px;color:#f7f8f4;font-size:.78rem}.theme-preview-dot{width:9px;height:9px;border-radius:50%;background:var(--preview-accent);box-shadow:0 0 14px var(--preview-accent)}.theme-preview-label{margin-right:auto;color:#aab4a9;font-size:.65rem}.theme-preview-message{margin-top:11px;padding:11px 12px;border-radius:12px;background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.09);color:#eef3ec;font-size:.75rem}.theme-preview-message b{color:var(--preview-accent)}
@media(max-width:760px){.app-page{width:calc(100% - 24px);padding-top:12px}.public-grid{grid-template-columns:1fr}.app-hero{padding:20px;gap:13px}.app-avatar{width:58px;height:58px;flex-basis:58px;font-size:2rem;border-radius:18px}.app-hero-side{display:none}.dashboard-hero{align-items:flex-start}.dashboard-hero .app-hero-side{display:flex;margin-right:0;align-items:flex-end}.dashboard-quick-actions .btn{font-size:.74rem;padding:9px 11px}.side-panel{padding:18px}}
@media(max-width:460px){.app-topbar{padding:10px 12px}.app-brand{font-size:.8rem}.theme-chip{font-size:.65rem;padding:6px 8px}.app-hero{align-items:flex-start;padding:17px}.app-hero h1{font-size:1.35rem}.app-hero p{font-size:.74rem}.dashboard-hero .app-hero-side{display:none}.dashboard-quick-actions .btn{flex:1}.dashboard-toolbar{display:grid;grid-template-columns:1fr 1fr}.dashboard-toolbar form{grid-column:1/-1}.dashboard-link-actions>*{min-width:28%}}

"""

# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------
HOME_HTML = """
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">
  <meta name="theme-color" content="#0b100c">
  <meta name="description" content="فحش‌کده لیمو؛ دیوار شخصی خودت را بساز و پیام‌های ناشناس را مدیریت کن.">
  <title>فحش‌کده لیمو 🍋 | حرفاتو نگه ندار</title>
  <style>{{ style }}</style>
</head>
<body class="landing-page">
<div class="ambient ambient-a"></div><div class="ambient ambient-b"></div><div class="ambient ambient-c"></div>
<div class="landing-shell">
  <header class="topbar glass-panel">
    <a class="brand" href="{{ url_for('home') }}"><span class="brand-mark">🍋</span><span>فحش‌کده <b>لیمو</b></span></a>
    <nav class="desktop-nav" aria-label="ناوبری اصلی">
      <a href="#features">امکانات</a><a href="#how-it-works">روش کار</a><a href="#faq">سوالات</a>
    </nav>
    <div class="telegram-contact-group" aria-label="راه‌های ارتباط تلگرام">
      <a class="telegram-link" href="https://t.me/sadaf_star" target="_blank" rel="noopener noreferrer" aria-label="باز کردن تلگرام sadaf star" title="تلگرام: @sadaf_star">
        <svg class="telegram-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M21.6 4.2 18.5 19c-.2 1-.8 1.2-1.6.7l-4.5-3.3-2.2 2.1c-.2.2-.4.4-.8.4l.3-4.6 8.3-7.5c.4-.3-.1-.5-.6-.2L7.2 13.4l-4.5-1.4c-1-.3-1-1 .2-1.4L20.1 4.1c.9-.3 1.7.2 1.5.1Z"/></svg>
        <span class="telegram-label">@sadaf_star</span>
      </a>
      <a class="telegram-link telegram-link-secondary" href="https://t.me/the_easy" target="_blank" rel="noopener noreferrer" aria-label="باز کردن تلگرام the easy" title="تلگرام: @the_easy">
        <svg class="telegram-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M21.6 4.2 18.5 19c-.2 1-.8 1.2-1.6.7l-4.5-3.3-2.2 2.1c-.2.2-.4.4-.8.4l.3-4.6 8.3-7.5c.4-.3-.1-.5-.6-.2L7.2 13.4l-4.5-1.4c-1-.3-1-1 .2-1.4L20.1 4.1c.9-.3 1.7.2 1.5.1Z"/></svg>
        <span class="telegram-label">@the_easy</span>
      </a>
    </div>
    <button class="nav-login" type="button" onclick="openPanel('loginPanel')"><span>ورود به داشبورد</span><b>↗</b></button>
  </header>

  {% with messages = get_flashed_messages(with_categories=true) %}
    {% for cat, msg in messages %}<div class="flash {{ cat }} landing-flash">{{ msg }}</div>{% endfor %}
  {% endwith %}

  <main>
    <section class="hero-section" id="top">
      <div class="hero-copy">
        <div class="eyebrow"><span class="pulse-dot"></span> دیوار حرف‌های نگفته، با طعم لیمو</div>
        <h1>حرفاتو نگه ندار؛<br><span>بذار بیان بیرون!</span></h1>
        <p class="hero-description">جنده خونتو بساز، لینکش رو برای دوستات بفرست و پیام‌های ناشناس رو توی یک داشبورد مرتب ببین. ساده، سریع و بی‌تعارف! 🍋</p>
        <div class="hero-actions">
          <button class="btn btn-primary-glass" type="button" onclick="openPanel('createPanel')">🍋 ساخت جنده خونه‌ی من <span>←</span></button>
          <button class="btn btn-secondary-glass" type="button" onclick="openPanel('loginPanel')"><span class="login-icon">↗</span> ورود به داشبورد</button>
        </div>
        <div class="hero-proof"><div class="proof-item"><span class="proof-icon">◎</span><span>نام فرستنده نمایش داده نمی‌شود</span></div><i></i><div class="proof-item"><span class="proof-icon">⚡</span><span>راه‌اندازی در چند قدم</span></div></div>
        <div class="hero-scroll"><span class="scroll-line"></span> برای دیدن امکانات پایین برو</div>
      </div>

      <div class="phone-stage" aria-label="پیش‌نمایش متحرک فحش‌کده لیمو در گوشی">
        <div class="stage-glow"></div><div class="stage-ring ring-a"></div><div class="stage-ring ring-b"></div>
        <div class="orbit-dot dot-a"></div><div class="orbit-dot dot-b"></div>
        <div class="float-chip chip-top"><span>🍋</span><div><b>کده‌ات آماده‌ست</b><small>فقط چند ثانیه تا شروع</small></div></div>
        <div class="float-chip chip-bottom"><span class="mini-bubble">💬</span><div><b>پیام جدید!</b><small>یک حرف تازه رسید</small></div><em>۱</em></div>

        <div class="device-wrap">
          <div class="device-shadow"></div>
          <div class="phone-device">
            <div class="phone-side side-left"></div><div class="phone-side side-right"></div>
            <div class="phone-bezel">
              <div class="phone-screen">
                <div class="phone-status"><span>۹:۴۱</span><span>●●●　◖</span></div>
                <div class="phone-dynamic-island"></div>
                <div class="app-topline"><div class="app-brand"><span>🍋</span><b>لیمو</b></div><span class="app-menu">•••</span></div>

                <div class="demo-screen active" data-screen="0">
                  <div class="app-greeting"><small>سلام! 👋</small><h3>دیوار تو آماده‌ست؟</h3><p>یک جنده خونه‌ی تازه برای حرف‌های بی‌تعارف.</p></div>
                  <div class="phone-create-card"><div class="preview-label">پیش‌نمایش جنده خونه</div><div class="mini-profile"><div class="mini-avatar">😎</div><div><b>دیوار حرفای نگفته</b><small>جنده خونه‌ی شخصی من</small></div></div><div class="mini-divider"></div><div class="mini-setting"><span>🎨 تم انتخابی</span><b>لیمویی روشن</b></div><div class="mini-setting"><span>🔗 لینک اختصاصی</span><b class="green-text">آماده‌ی ساخت</b></div><div class="phone-primary-button">ساخت جنده خونه‌ی من <span>←</span></div></div>
                  <div class="phone-hint">۱. اسم و ظاهر جنده خونه‌ات رو انتخاب کن</div>
                </div>

                <div class="demo-screen" data-screen="1">
                  <div class="app-greeting"><small>عالی شد! 🎉</small><h3>حالا لینکت رو پخش کن</h3><p>دوستات با این لینک برات پیام می‌ذارن.</p></div>
                  <div class="phone-share-card"><div class="share-illustration">🔗</div><b>لینک اختصاصی تو</b><div class="fake-link">lemon.page/u/ABC123</div><div class="phone-primary-button" onclick="copyDemoLink()">کپی لینک نمونه <span>⧉</span></div><div class="share-caption">لینک رو توی بیو یا گروه دوستات بذار.</div></div>
                  <div class="phone-hint">۲. لینک رو با بقیه به اشتراک بذار</div>
                </div>

                <div class="demo-screen" data-screen="2">
                  <div class="app-greeting"><small>داشبورد تو 📥</small><h3>پیام‌هات رسیدن!</h3><p>همه‌چیز یک‌جا و مرتب.</p></div>
                  <div class="inbox-summary"><div><b>۱۲</b><small>پیام دریافتی</small></div><span>+۳ امروز</span></div>
                  <div class="phone-message"><div class="message-meta"><span>👤 ناشناس</span><small>همین الان</small></div><p>تو از چیزی که فکر میکردم جنده تری😄</p><div class="message-reaction">💛　🔥　😂</div></div>
                  <div class="phone-message second-message"><div class="message-meta"><span>👤 ناشناس</span><small>۲ دقیقه پیش</small></div><p>بالاخره یکی باید اینو بهت می‌گفت!</p></div>
                  <div class="phone-hint">۳. پیام‌ها رو توی داشبورد مدیریت کن</div>
                </div>
                <div class="phone-bottom-nav"><span class="nav-active">⌂<small>خانه</small></span><span>✉<small>پیام‌ها</small></span><span>⚙<small>تنظیمات</small></span></div>
              </div>
            </div>
          </div>
        </div>
        <div class="demo-controls"><div class="demo-caption"><span>پیش‌نمایش تعاملی</span><b id="demoStepTitle">۱ / ساخت جنده خونه</b></div><div class="demo-tabs"><button class="demo-tab active" type="button" data-go="0" onclick="showDemoStep(0)"><i>۱</i> ساخت</button><button class="demo-tab" type="button" data-go="1" onclick="showDemoStep(1)"><i>۲</i> اشتراک</button><button class="demo-tab" type="button" data-go="2" onclick="showDemoStep(2)"><i>۳</i> مدیریت</button></div></div>
      </div>
    </section>

    <section class="trust-strip glass-panel"><span>یک تجربه‌ی ساده و جمع‌وجور</span><i></i><b>🍋 ساخت جنده خونه</b><i></i><b>🔗 لینک شخصی</b><i></i><b>💬 صندوق پیام</b><i></i><b>⚙ مدیریت کامل</b></section>

    <section class="features-section" id="features">
      <div class="section-heading"><span class="section-kicker">امکانات لیمویی</span><h2>همه‌چیز برای یک دیوار شخصی</h2><p>ظاهر ساده برای فرستنده‌ها، ابزارهای مرتب برای صاحب جنده خونه.</p></div>
      <div class="feature-grid">
        <article class="feature-card glass-panel"><div class="feature-icon icon-lemon">🍋</div><span class="feature-number">۰۱</span><h3>جنده خونه‌ی مخصوص خودت</h3><p>اسم، بیو، آواتار و تم دلخواهت رو انتخاب کن و فضای خودت رو بساز.</p><div class="feature-line"></div></article>
        <article class="feature-card glass-panel"><div class="feature-icon icon-violet">🔗</div><span class="feature-number">۰۲</span><h3>لینک اختصاصی</h3><p>یک لینک آماده‌ی اشتراک‌گذاری داشته باش تا بقیه راحت به جنده خونه‌ات برسن.</p><div class="feature-line"></div></article>
        <article class="feature-card glass-panel"><div class="feature-icon icon-mint">📥</div><span class="feature-number">۰۳</span><h3>صندوق پیام مرتب</h3><p>پیام‌ها رو با فیلتر و جست‌وجو پیدا کن و موارد مهم رو سنجاق یا آرشیو کن.</p><div class="feature-line"></div></article>
        <article class="feature-card glass-panel"><div class="feature-icon icon-pink">🎭</div><span class="feature-number">۰۴</span><h3>حال‌وهوای دلخواه</h3><p>برای جنده خونه‌ات آواتار و ظاهر متفاوت انتخاب کن تا شبیه خودت باشه.</p><div class="feature-line"></div></article>
      </div>
    </section>

    <section class="how-section" id="how-it-works">
      <div class="how-copy"><span class="section-kicker">شروع بدون دردسر</span><h2>از ساخت تا اولین پیام،<br><em>فقط سه قدم فاصله‌ست.</em></h2><p>قرار نیست با تنظیمات پیچیده درگیر بشی. جنده خونه‌ات رو بساز، لینکش رو بفرست و پیام‌ها رو از داشبورد مدیریت کن.</p><button class="btn btn-primary-glass" onclick="openPanel('createPanel')" type="button">همین حالا شروع کن <span>←</span></button></div>
      <div class="steps-list"><div class="step-row"><div class="step-index">۱</div><div><h3>جنده خونه‌ات رو بساز</h3><p>اسم و ظاهر دلخواهت رو انتخاب کن و رمز مالک بذار.</p></div><span class="step-symbol">✦</span></div><div class="step-row"><div class="step-index">۲</div><div><h3>لینک رو منتشر کن</h3><p>لینک اختصاصی رو کپی کن و برای دوستات بفرست.</p></div><span class="step-symbol">↗</span></div><div class="step-row"><div class="step-index">۳</div><div><h3>پیام‌ها رو مدیریت کن</h3><p>با ورود به داشبورد، پیام‌ها رو ببین و مرتب کن.</p></div><span class="step-symbol">☷</span></div></div>
    </section>

    <section class="faq-section" id="faq"><div class="section-heading"><span class="section-kicker">چند سوال کوتاه</span><h2>قبل از شروع، اینا رو بدون</h2></div><div class="faq-list"><details class="faq-item"><summary>چطور جنده خونه‌ی خودم رو بسازم؟ <span>＋</span></summary><p>روی دکمه‌ی «ساخت جنده خونه‌ی من» بزن، مشخصات رو وارد کن و رمز مالک تعیین کن.</p></details><details class="faq-item"><summary>چطور پیام‌ها رو ببینم؟ <span>＋</span></summary><p>با کد جنده خونه و رمز مالک وارد داشبورد شو؛ پیام‌های دریافتی همون‌جا نمایش داده می‌شن.</p></details><details class="faq-item"><summary>فرستنده‌ها با اسم خودشون نمایش داده می‌شن؟ <span>＋</span></summary><p>نام فرستنده در صندوق پیام نمایش داده نمی‌شه. برای کنترل ارسال‌های پشت‌سرهم، سرویس محدودیت زمانی دارد.</p></details></div></section>

    <section class="bottom-cta glass-panel"><div class="cta-lemon">🍋</div><div class="cta-copy"><span class="section-kicker">وقتشه شروع کنی</span><h2>حرفای نگفته رو بسپار به دیوار لیمو.</h2><p>جنده خونتو بساز و لینک اختصاصی بگیر.</p></div><button class="btn btn-primary-glass" onclick="openPanel('createPanel')" type="button">ساخت جنده خونه‌ی من <span>←</span></button></section>
  </main>
  <footer class="landing-footer"><a class="brand footer-brand" href="#top"><span class="brand-mark">🍋</span><span>فحش‌کده <b>لیمو</b></span></a><span>ناشناس، ساده، بی‌تعارف</span><a href="#top">بازگشت به بالا ↑</a></footer>
</div>

<div class="modal-backdrop" id="createPanel" onclick="backdropClose(event,'createPanel')" aria-hidden="true">
  <section class="modal-card glass-panel" role="dialog" aria-modal="true" aria-labelledby="createTitle">
    <button class="modal-close" type="button" onclick="closePanel('createPanel')" aria-label="بستن">×</button>
    <div class="modal-kicker">🍋 شروع تازه</div><h2 id="createTitle">جنده خونتو بساز</h2><p class="modal-subtitle">چندتا جزئیات کوچیک و تمام!</p>
    <form method="POST" action="{{ url_for('create_kade') }}">
      <label>اسم جنده خونه</label><input name="name" maxlength="25" required placeholder="مثلاً: دیوار حرفای نگفته">
      <label>بیو کوتاه <span class="optional">اختیاری</span></label><input name="bio" maxlength="120" placeholder="یه جمله درباره جنده خونه‌ات...">
      <div class="form-two"><div><label>آواتار جنده خونه</label><select name="avatar">{% for k,v in avatars.items() %}<option value="{{ k }}">{{ v }}</option>{% endfor %}</select></div><div class="theme-current-note"><label>تم انتخابی</label><div class="selected-theme-readout"><span id="createThemeIcon">🧱</span><b id="createThemeName">گرافیتی شهری</b></div></div></div>
      <input type="hidden" name="theme" id="createThemeSelect" value="wall">
      <div class="theme-picker-grid" id="createThemePicker" aria-label="انتخاب تم بصری">
        {% for k,v in themes.items() %}<button type="button" class="theme-picker-option {% if loop.first %}selected{% endif %}" data-theme-choice="{{ k }}" aria-pressed="{{ 'true' if loop.first else 'false' }}"><span class="theme-option-icon">{{ theme_icons.get(k, '✨') }}</span><span class="theme-option-name">{{ v }}</span><span class="theme-option-check">✓</span></button>{% endfor %}
      </div>
      <div class="theme-live-preview theme-wall" id="createThemePreview" data-theme="wall"><div class="theme-preview-top"><span class="theme-preview-dot"></span><b id="createThemePreviewName">گرافیتی شهری</b><small class="theme-preview-label">پیش‌نمایش زنده</small></div><div class="theme-preview-profile"><span class="theme-preview-avatar">😎</span><span><b>دیوار حرفای نگفته</b><small>پیام ناشناس برای تو</small></span><i>● آنلاین</i></div><div class="theme-preview-message"><b>💬 یک پیام تازه</b><p>بالاخره یکی باید اینو بهت می‌گفت! 😄</p></div><div class="theme-preview-footer"><span>🔒 ناشناس</span><b>ارسال پیام ←</b></div></div>
      <label>رمز عبور مالک</label><input type="password" name="password" required minlength="4" placeholder="حداقل ۴ کاراکتر">
      <button type="submit" class="btn btn-primary-glass btn-full modal-submit">ساخت جنده خونه و دریافت لینک 🍋</button>
    </form>
    <p class="modal-switch">از قبل جنده خونه داری؟ <button type="button" onclick="switchPanel('createPanel','loginPanel')">ورود به داشبورد</button></p>
  </section>
</div>

<div class="modal-backdrop" id="loginPanel" onclick="backdropClose(event,'loginPanel')" aria-hidden="true">
  <section class="modal-card glass-panel login-modal" role="dialog" aria-modal="true" aria-labelledby="loginTitle">
    <button class="modal-close" type="button" onclick="closePanel('loginPanel')" aria-label="بستن">×</button>
    <div class="modal-kicker">🔐 خوش برگشتی</div><h2 id="loginTitle">ورود به داشبورد</h2><p class="modal-subtitle">کد جنده خونه و رمزت رو وارد کن.</p>
    <form method="POST" action="{{ url_for('owner_login') }}">
      <label>کد جنده خونه</label><input name="code" required autocomplete="username" placeholder="مثلاً AB12CD">
      <label>رمز عبور</label><input type="password" name="password" required autocomplete="current-password" placeholder="رمز عبور مالک">
      <button type="submit" class="btn btn-primary-glass btn-full modal-submit">ورود به داشبورد <span>←</span></button>
    </form>
    <p class="modal-switch">هنوز جنده خونه نساختی؟ <button type="button" onclick="switchPanel('loginPanel','createPanel')">ساخت جنده خونه جدید</button></p>
  </section>
</div>
<div class="demo-toast" id="demoToast" role="status">لینک نمایشی کپی شد 🍋</div>

<script>
function openPanel(id){const el=document.getElementById(id);if(!el)return;el.classList.add('is-open');el.setAttribute('aria-hidden','false');document.body.classList.add('modal-active');setTimeout(()=>el.querySelector('input')?.focus(),180)}
function closePanel(id){const el=document.getElementById(id);if(!el)return;el.classList.remove('is-open');el.setAttribute('aria-hidden','true');if(!document.querySelector('.modal-backdrop.is-open'))document.body.classList.remove('modal-active')}
function switchPanel(from,to){closePanel(from);setTimeout(()=>openPanel(to),150)}
function backdropClose(e,id){if(e.target.id===id)closePanel(id)}
document.addEventListener('keydown',e=>{if(e.key==='Escape')document.querySelectorAll('.modal-backdrop.is-open').forEach(x=>closePanel(x.id))});
(function(){
    const select=document.getElementById('createThemeSelect');
    const preview=document.getElementById('createThemePreview');
    const picker=document.getElementById('createThemePicker');
    const backdrop=document.getElementById('createPanel');
    const label=document.getElementById('createThemeName');
    const previewLabel=document.getElementById('createThemePreviewName');
    const icon=document.getElementById('createThemeIcon');
    if(!select||!preview||!picker||!backdrop)return;
    const themeClasses=['wall','dumpster','bag','tree','aurora','ocean','sunset','lavender','rose','noir'].map(x=>'theme-'+x);
    function sync(theme){
        const key=theme||select.value||'wall';
        select.value=key;
        preview.dataset.theme=key;
        preview.classList.remove(...themeClasses);preview.classList.add('theme-'+key);
        backdrop.classList.remove(...themeClasses);backdrop.classList.add('theme-'+key);
        const active=picker.querySelector('[data-theme-choice="'+key+'"]');
        picker.querySelectorAll('.theme-picker-option').forEach(btn=>{const on=btn===active;btn.classList.toggle('selected',on);btn.setAttribute('aria-pressed',on?'true':'false');});
        if(active){const name=active.querySelector('.theme-option-name')?.textContent?.trim()||'';const emoji=active.querySelector('.theme-option-icon')?.textContent?.trim()||'✨';if(label)label.textContent=name;if(previewLabel)previewLabel.textContent=name;if(icon)icon.textContent=emoji;}
    }
    picker.addEventListener('click',e=>{const button=e.target.closest('[data-theme-choice]');if(button)sync(button.dataset.themeChoice);});
    sync('wall');
})();
const demoTitles=['۱ / ساخت کده','۲ / اشتراک لینک','۳ / مدیریت پیام‌ها'];
function showDemoStep(n){document.querySelectorAll('.demo-screen').forEach(x=>x.classList.toggle('active',Number(x.dataset.screen)===n));document.querySelectorAll('.demo-tab').forEach(x=>x.classList.toggle('active',Number(x.dataset.go)===n));document.getElementById('demoStepTitle').textContent=demoTitles[n];}
function copyDemoLink(){const t=document.getElementById('demoToast');t.textContent='این لینک فقط نمونه‌ی نمایشی است 🍋';t.classList.add('show');setTimeout(()=>t.classList.remove('show'),2100)}
if(location.hash==='#access')openPanel('loginPanel');
const revealObserver=('IntersectionObserver' in window)?new IntersectionObserver(entries=>entries.forEach(e=>{if(e.isIntersecting){e.target.classList.add('is-visible');revealObserver.unobserve(e.target)}}),{threshold:.12}):null;
if(revealObserver)document.querySelectorAll('.feature-card,.step-row,.faq-item,.bottom-cta').forEach(el=>{el.classList.add('reveal');revealObserver.observe(el)});
let demoTimer=setInterval(()=>{const current=document.querySelector('.demo-tab.active');const next=((Number(current?.dataset.go)||0)+1)%3;showDemoStep(next)},5200);
document.querySelector('.phone-stage')?.addEventListener('mouseenter',()=>clearInterval(demoTimer),{once:true});
</script>
</body>
</html>
"""

CREATE_SUCCESS_HTML = """
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">
    <meta name="theme-color" content="#10141c">
    <title>جنده خونه آماده شد | فحش‌کده لیمو 🍋</title>
    <style>{{ style }}</style>
</head>
<body class="themed-app theme-{{ theme|default('wall') }}">
<div class="app-page success-page">
    <nav class="app-topbar">
        <a class="app-brand" href="{{ url_for('home') }}"><span class="app-brand-mark">🍋</span><span>فحش‌کده لیمو</span></a>
        <span class="status-chip"><i></i> جنده خونه با موفقیت ساخته شد</span>
    </nav>

    <header class="app-hero success-hero">
        <div class="app-avatar success-avatar">🎉</div>
        <div class="app-hero-copy"><span class="app-kicker">همه‌چیز آماده‌ی شروعه</span><h1>جنده خونه‌ات ساخته شد!</h1><p>حالا لینک اختصاصی رو با دوستات به اشتراک بذار تا پیام‌هاشون توی صندوقت جمع بشه.</p></div>
        <div class="success-seal" aria-hidden="true">✓</div>
    </header>

    <main class="success-layout">
        <section class="card success-main-card">
            <div class="success-card-heading"><div><span class="app-kicker">لینک اختصاصی تو</span><h2>این لینک رو پخش کن 🔗</h2></div><span class="theme-chip"><i></i>{{ themes.get(theme, 'تم اختصاصی') }}</span></div>
            <div class="share-box success-share-box"><input id="shareLink" value="{{ share_url }}" readonly aria-label="لینک اختصاصی جنده خونه"><button class="btn btn-sm" type="button" onclick="copyLink()">کپی لینک <span>⧉</span></button></div>
            <div class="success-code-row"><div><span>کد ورود به داشبورد</span><small>برای ورود بعدی نگهش دار</small></div><strong>{{ code }}</strong></div>
            <div class="success-security-note"><span>🔐</span><p>رمزی که موقع ساخت انتخاب کردی، کلید ورود به داشبوردته. اون رو در اختیار دیگران نذار.</p></div>
            <div class="success-actions">
                <a href="{{ url_for('owner_dashboard', code=code) }}" class="btn btn-full">رفتن به داشبورد <span>←</span></a>
                <a href="{{ url_for('public_send', code=code) }}" class="btn btn-outline btn-full" target="_blank" rel="noopener">مشاهده صفحه عمومی ↗</a>
            </div>
            <div class="success-share-shortcuts"><a href="https://wa.me/?text={{ ('بیا به جنده خونه من پیام بده 🍋 ' ~ share_url)|urlencode }}" target="_blank" rel="noopener">ارسال در واتساپ</a><a href="https://t.me/share/url?url={{ share_url|urlencode }}&text={{ 'بیا به جنده خونه من پیام بده 🍋'|urlencode }}" target="_blank" rel="noopener">ارسال در تلگرام</a></div>
        </section>

        <aside class="side-panel success-next-panel">
            <div class="success-next-icon">🚀</div><h3>قدم بعدی چیه؟</h3><p>سه کار کوچیک انجام بده تا جنده خونه‌ات راه بیفته.</p>
            <div class="success-step"><span>۱</span><div><b>لینک رو کپی کن</b><small>برای دوستات یا شبکه‌های اجتماعی بفرست.</small></div></div>
            <div class="success-step"><span>۲</span><div><b>اولین پیام رو دریافت کن</b><small>پیام‌های ناشناس وارد صندوقت می‌شن.</small></div></div>
            <div class="success-step"><span>۳</span><div><b>داشبورد رو بررسی کن</b><small>پیام‌ها رو سنجاق، آرشیو یا حذف کن.</small></div></div>
            <div class="success-theme-note"><i></i> تم انتخابی تو روی صفحه عمومی و داشبورد فعاله.</div>
        </aside>
    </main>
    <footer class="footer">فحش‌کده لیمو 🍋 <span>•</span> فضای خودته، حالشو ببر.</footer>
</div>
<div id="toast" class="toast" role="status" aria-live="polite">لینک کپی شد ✨</div>
<script>
async function copyLink(){
    const el=document.getElementById('shareLink');
    try{await navigator.clipboard.writeText(el.value)}
    catch(e){el.focus();el.select();document.execCommand('copy')}
    const toast=document.getElementById('toast');toast.classList.add('show');
    setTimeout(()=>toast.classList.remove('show'),2300);
}
</script>
</body>
</html>
"""

PUBLIC_SEND_HTML = """
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">
    <meta name="theme-color" content="#10141c">
    <title>ارسال پیام به {{ kade.name }} | فحش‌کده لیمو 🍋</title>
    <style>{{ style }}</style>
</head>
<body class="themed-app theme-{{ kade.theme|default('wall') }}">
<div class="app-page">
    <nav class="app-topbar">
        <a class="app-brand" href="{{ url_for('home') }}"><span class="app-brand-mark">🍋</span><span>فحش‌کده لیمو</span></a>
        <span class="theme-chip"><i></i>{{ themes.get(kade.theme, 'تم اختصاصی') }}</span>
    </nav>

    <header class="app-hero">
        <div class="app-avatar">{{ avatars.get(kade.avatar, '💀').split()[0] }}</div>
        <div class="app-hero-copy">
            <span class="app-kicker">یک پیام ناشناس برای</span>
            <h1>{{ kade.name }}</h1>
            <p>{{ kade.bio if kade.bio else 'اینجا می‌تونی حرفت رو راحت و بی‌تعارف بنویسی.' }}</p>
        </div>
        <div class="app-hero-side"><span class="status-chip"><i></i> صندوق پیام فعال</span><span class="theme-chip">🍋 فضای اختصاصی</span></div>
    </header>

    {% with messages = get_flashed_messages(with_categories=true) %}
      {% for cat, msg in messages %}<div class="flash {{ cat }}">{{ msg }}</div>{% endfor %}
    {% endwith %}

    {% if kade.is_paused %}
      <div class="card" style="text-align:center;padding:38px 24px!important;">
        <div style="font-size:2.7rem;margin-bottom:10px">⏸️</div>
        <h2 style="font-size:1.2rem;margin-bottom:7px">دریافت پیام موقتاً متوقف شده</h2>
        <p style="color:var(--theme-muted);font-size:.83rem">صاحب این جنده خونه فعلاً دریافت پیام رو غیرفعال کرده. بعداً دوباره سر بزن.</p>
      </div>
    {% else %}
      <div class="public-grid">
        <section class="card send-card">
          <div class="send-card-head"><h2>حرفت رو بنداز وسط 💬</h2><span>ناشناس و بی‌تعارف</span></div>
          <form method="POST">
            <label>سبک پیام</label>
            <select name="category">
              {% for k,v in categories.items() %}<option value="{{ k }}">{{ v }}</option>{% endfor %}
            </select>

            <label>استیکر پیام</label>
            <input type="hidden" name="sticker" id="stickerInput" value="🔥">
            <div class="sticker-grid">
              {% for s in stickers %}
                <button type="button" class="sticker-btn {% if loop.first %}selected{% endif %}" onclick="selectSticker(this, '{{ s }}')">{{ s }}</button>
              {% endfor %}
            </div>

            <label>متن پیام</label>
            <textarea id="messageContent" name="content" maxlength="500" required placeholder="هر چی تو دلت مونده بنویس..." oninput="updateCount()"></textarea>
            <div class="char-row"><span>حداکثر ۵۰۰ کاراکتر</span><span id="charCount">۰ / ۵۰۰</span></div>

            <label>اسم نمایشی <span style="opacity:.7">(اختیاری)</span></label>
            <input name="fake_name" maxlength="30" placeholder="مثلاً: یه دوست ناشناس">
            <button type="submit" class="btn btn-full" style="margin-top:1.35rem">ارسال پیام 💌</button>
          </form>
        </section>

        <aside class="side-panel">
          <h3>اینجا چه خبره؟</h3>
          <p>این صفحه مخصوص {{ kade.name }} ساخته شده. پیامت رو بنویس و بدون نمایش نام واقعی، ارسالش کن.</p>
          <div class="side-feature"><span class="side-icon">🕶️</span><div><b>حریم خصوصی</b><br>نام واقعی فرستنده نشان داده نمی‌شه.</div></div>
          <div class="side-feature"><span class="side-icon">⚡</span><div><b>ساده و سریع</b><br>پیامت مستقیم به صندوق جنده خونه می‌رسه.</div></div>
          <div class="side-feature"><span class="side-icon">🎨</span><div><b>{{ themes.get(kade.theme, 'تم اختصاصی') }}</b><br>ظاهر این صفحه با تم انتخابی صاحب جنده خونه هماهنگه.</div></div>
          <div style="margin-top:15px;padding-top:13px;border-top:1px solid var(--theme-line);font-size:.7rem;color:var(--theme-muted)">🍋 ساخته‌شده با فحش‌کده لیمو</div>
        </aside>
      </div>
    {% endif %}
    <footer class="footer">فحش‌کده لیمو 🍋 <span style="opacity:.7">•</span> فضای ناشناس تو</footer>
</div>
<script>
function selectSticker(btn, s) {
    document.querySelectorAll('.sticker-btn').forEach(b => b.classList.remove('selected'));
    btn.classList.add('selected');
    document.getElementById('stickerInput').value = s;
}
function updateCount() {
    const field = document.getElementById('messageContent');
    const count = document.getElementById('charCount');
    if (!field || !count) return;
    count.textContent = `${field.value.length} / ۵۰۰`;
}
updateCount();
</script>
</body>
</html>
"""
DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">
    <meta name="theme-color" content="#10141c">
    <title>داشبورد {{ kade.name }} | فحش‌کده لیمو 🍋</title>
    <style>{{ style }}</style>
</head>
<body class="themed-app theme-{{ kade.theme|default('wall') }}">
<div class="app-page">
    <nav class="app-topbar">
        <a class="app-brand" href="{{ url_for('home') }}"><span class="app-brand-mark">🍋</span><span>فحش‌کده لیمو</span></a>
        <span class="theme-chip"><i></i>{{ themes.get(kade.theme, 'تم اختصاصی') }}</span>
        <div class="telegram-contact-group app-telegram-contact-group" aria-label="راه‌های ارتباط تلگرام">
            <a class="telegram-link app-telegram-link" href="https://t.me/sadaf_star" target="_blank" rel="noopener noreferrer" aria-label="باز کردن تلگرام sadaf star" title="تلگرام: @sadaf_star">
                <svg class="telegram-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M21.6 4.2 18.5 19c-.2 1-.8 1.2-1.6.7l-4.5-3.3-2.2 2.1c-.2.2-.4.4-.8.4l.3-4.6 8.3-7.5c.4-.3-.1-.5-.6-.2L7.2 13.4l-4.5-1.4c-1-.3-1-1 .2-1.4L20.1 4.1c.9-.3 1.7.2 1.5.1Z"/></svg>
                <span class="telegram-label">@sadaf_star</span>
            </a>
            <a class="telegram-link telegram-link-secondary app-telegram-link" href="https://t.me/the_easy" target="_blank" rel="noopener noreferrer" aria-label="باز کردن تلگرام the easy" title="تلگرام: @the_easy">
                <svg class="telegram-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M21.6 4.2 18.5 19c-.2 1-.8 1.2-1.6.7l-4.5-3.3-2.2 2.1c-.2.2-.4.4-.8.4l.3-4.6 8.3-7.5c.4-.3-.1-.5-.6-.2L7.2 13.4l-4.5-1.4c-1-.3-1-1 .2-1.4L20.1 4.1c.9-.3 1.7.2 1.5.1Z"/></svg>
                <span class="telegram-label">@the_easy</span>
            </a>
        </div>
    </nav>

    <header class="app-hero dashboard-hero">
        <div class="app-avatar">{{ avatars.get(kade.avatar, '💀').split()[0] }}</div>
        <div class="app-hero-copy">
            <span class="app-kicker">پنل مدیریت اختصاصی</span>
            <h1>{{ kade.name }}</h1>
            <p>{{ kade.bio if kade.bio else 'پیام‌ها و تنظیمات جنده خونه‌ات رو از اینجا مدیریت کن.' }}</p>
            <div class="dashboard-quick-actions">
                <a class="btn btn-outline btn-sm" href="{{ url_for('public_send', code=kade.code) }}" target="_blank">مشاهده صفحه عمومی ↗</a>
                <a class="btn btn-outline btn-sm" href="{{ url_for('settings', code=kade.code) }}">⚙ تنظیمات جنده خونه</a>
            </div>
        </div>
        <div class="app-hero-side">
            <span class="status-chip"><i></i>{% if kade.is_paused %}دریافت متوقف است{% else %}دریافت پیام فعال{% endif %}</span>
            <span class="theme-chip">{{ themes.get(kade.theme, 'تم اختصاصی') }}</span>
        </div>
    </header>

    {% with messages = get_flashed_messages(with_categories=true) %}
      {% for cat, msg in messages %}<div class="flash {{ cat }}">{{ msg }}</div>{% endfor %}
    {% endwith %}

    <section class="stats">
        <div class="stat"><strong>{{ total }}</strong><span>کل پیام‌های دریافتی</span></div>
        <div class="stat"><strong>{{ pinned }}</strong><span>پیام‌های سنجاق‌شده</span></div>
    </section>

    <section class="card dashboard-link-card">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
            <h3>لینک اختصاصی جنده خونه 🔗</h3><span class="status-chip"><i></i> آماده اشتراک‌گذاری</span>
        </div>
        <div class="share-box"><input id="shareLink" value="{{ share_url }}" readonly><button class="btn btn-sm" type="button" onclick="copyLink()">کپی لینک</button></div>
        <div class="dashboard-link-actions">
            <a class="btn btn-outline btn-sm" href="https://wa.me/?text={{ share_text|urlencode }}" target="_blank" rel="noopener">واتساپ</a>
            <a class="btn btn-outline btn-sm" href="https://t.me/share/url?url={{ share_url|urlencode }}&text={{ share_text|urlencode }}" target="_blank" rel="noopener">تلگرام</a>
            <a class="btn btn-outline btn-sm" href="{{ url_for('public_send', code=kade.code) }}" target="_blank">باز کردن صفحه</a>
        </div>
    </section>

    <section class="card">
        <div class="dashboard-section-title" style="margin:0 0 13px"><div><h2>مدیریت جنده خونه</h2><p>وضعیت دریافت پیام و حساب رو کنترل کن.</p></div></div>
        <div class="dashboard-toolbar">
            <form method="POST" action="{{ url_for('toggle_pause', code=kade.code) }}">
                <button type="submit" class="btn {% if kade.is_paused %}btn-green{% else %}btn-outline{% endif %} btn-full btn-sm">{% if kade.is_paused %}▶️ ازسرگیری دریافت{% else %}⏸ توقف دریافت{% endif %}</button>
            </form>
            <a href="{{ url_for('settings', code=kade.code) }}" class="btn btn-outline btn-sm">⚙️ تنظیمات</a>
            <a href="{{ url_for('logout') }}" class="btn btn-outline btn-sm">خروج از حساب</a>
        </div>
    </section>

    <div class="dashboard-section-title"><div><h2>صندوق پیام‌ها 💬</h2><p>پیام‌ها رو جستجو، فیلتر و مدیریت کن.</p></div></div>
    <div class="filter-bar">
        <a href="?filter=all" class="filter-btn {% if filter == 'all' %}active{% endif %}">همه</a>
        <a href="?filter=pinned" class="filter-btn {% if filter == 'pinned' %}active{% endif %}">سنجاق‌شده</a>
        <a href="?filter=archived" class="filter-btn {% if filter == 'archived' %}active{% endif %}">آرشیو</a>
    </div>
    <div class="search-wrap"><input id="messageSearch" type="search" placeholder="جستجو بین پیام‌ها..." aria-label="جستجو بین پیام‌ها" oninput="filterMessages()"></div>
    <div id="searchStatus" class="char-row" aria-live="polite"></div>

    {% if not messages %}
      <div class="message-empty"><div class="empty-emoji">📭</div><b>هنوز پیامی نرسیده</b><p style="font-size:.8rem;margin-top:6px">لینک اختصاصی جنده خونه‌ات رو با دوستات به اشتراک بذار.</p></div>
    {% endif %}

    {% for m in messages %}
      <article class="message-card {% if m.is_pinned %}pinned{% endif %}" data-search="{{ (m.content ~ ' ' ~ m.fake_name ~ ' ' ~ categories.get(m.category, m.category))|lower }}">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:9px">
          <span style="font-size:1.5rem">{{ m.sticker }}</span>
          <span style="font-size:.72rem;color:var(--theme-muted)">{{ categories.get(m.category, m.category) }} · {{ m.fake_name if m.fake_name else 'ناشناس' }}</span>
        </div>
        <div style="white-space:pre-wrap;font-size:.94rem;line-height:1.9">{{ m.content }}</div>
        <div style="margin-top:9px;font-size:.7rem;color:var(--theme-muted)">{{ m.created_at[:16].replace('T', ' ') }}</div>
        <div class="action-row">
          <form method="POST" action="{{ url_for('toggle_pin', msg_id=m.id) }}"><button type="submit" class="btn btn-outline btn-sm">{% if m.is_pinned %}برداشتن سنجاق{% else %}📌 سنجاق{% endif %}</button></form>
          <form method="POST" action="{{ url_for('toggle_archive', msg_id=m.id) }}"><button type="submit" class="btn btn-outline btn-sm">{% if m.is_archived %}بازگردانی از آرشیو{% else %}آرشیو{% endif %}</button></form>
          <form method="POST" action="{{ url_for('delete_message', msg_id=m.id) }}" onsubmit="return confirm('از حذف این پیام مطمئنی؟')"><button type="submit" class="btn btn-outline btn-sm">حذف پیام</button></form>
        </div>
      </article>
    {% endfor %}

    <footer class="footer">فحش‌کده لیمو 🍋 <span style="opacity:.7">•</span> فضای ناشناس تو</footer>
</div>
<div id="toast" class="toast" role="status" aria-live="polite">لینک کپی شد ✨</div>
<script>
async function copyLink() {
    const el = document.getElementById('shareLink');
    try { await navigator.clipboard.writeText(el.value); }
    catch (e) { el.focus(); el.select(); document.execCommand('copy'); }
    const toast = document.getElementById('toast');
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), 2200);
}
function filterMessages() {
    const field = document.getElementById('messageSearch');
    const status = document.getElementById('searchStatus');
    if (!field || !status) return;
    const q = field.value.trim().toLocaleLowerCase('fa');
    const cards = [...document.querySelectorAll('.message-card')];
    let shown = 0;
    cards.forEach(card => {
        const match = (card.dataset.search || '').includes(q);
        card.style.display = match ? '' : 'none';
        if (match) shown++;
    });
    status.textContent = q ? `${shown} پیام پیدا شد` : `${cards.length} پیام در این فهرست`;
}
filterMessages();
</script>
</body>
</html>
"""
SETTINGS_HTML = """
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">
    <title>تنظیمات {{ kade.name }} | فحش‌کده لیمو 🍋</title>
    <style>{{ style }}</style>
</head>
<body class="themed-app theme-{{ kade.theme|default('wall') }}">
<div class="app-page">
    <nav class="app-topbar">
        <a class="app-brand" href="{{ url_for('home') }}"><span class="app-brand-mark">🍋</span><span>فحش‌کده لیمو</span></a>
        <span class="theme-chip"><i></i>تنظیم ظاهر جنده خونه</span>
    </nav>
    <header class="app-hero">
        <div class="app-avatar">🎨</div>
        <div class="app-hero-copy"><span class="app-kicker">شخصی‌سازی</span><h1>تنظیمات جنده خونه</h1><p>ظاهر، نام و مشخصات صفحه عمومی خودت رو تغییر بده.</p></div>
    </header>
    <div class="container" style="padding-top:0">
        {% with messages = get_flashed_messages(with_categories=true) %}
          {% for cat, msg in messages %}<div class="flash {{ cat }}">{{ msg }}</div>{% endfor %}
        {% endwith %}
        <section class="card">
            <form method="POST">
                <label>اسم جنده خونه</label>
                <input name="name" value="{{ kade.name }}" maxlength="25" required>

                <label>بیو</label>
                <input name="bio" value="{{ kade.bio }}" maxlength="120">

                <label>تم بصری</label>
                <select name="theme" id="settingsThemeSelect">
                    {% for k,v in themes.items() %}<option value="{{ k }}" {% if kade.theme == k %}selected{% endif %}>{{ v }}</option>{% endfor %}
                </select>
                <div class="theme-live-preview" id="settingsThemePreview" data-theme="{{ kade.theme }}">
                    <div class="theme-preview-top"><span class="theme-preview-dot"></span><b id="settingsThemeName">{{ themes.get(kade.theme, 'دیوار ننگ') }}</b><small class="theme-preview-label">پیش‌نمایش زنده</small></div>
                    <div class="theme-preview-message">یک پیام نمونه در تم انتخابی <b>لیمو</b> 🍋</div>
                </div>

                <label>آواتار</label>
                <select name="avatar">{% for k,v in avatars.items() %}<option value="{{ k }}" {% if kade.avatar == k %}selected{% endif %}>{{ v }}</option>{% endfor %}</select>

                <label>رمز عبور جدید <span style="opacity:.7">(خالی بذار اگر نمی‌خوای عوضش کنی)</span></label>
                <input type="password" name="password" minlength="4" placeholder="رمز جدید">

                <button type="submit" class="btn btn-full" style="margin-top:1.4rem">ذخیره تغییرات ✨</button>
            </form>
        </section>
        <a href="{{ url_for('owner_dashboard', code=kade.code) }}" class="btn btn-outline btn-full" style="margin-top:8px">← برگشت به داشبورد</a>
        <footer class="footer">فحش‌کده لیمو 🍋</footer>
    </div>
</div>
<script>
(function(){
    const select=document.getElementById('settingsThemeSelect');
    const preview=document.getElementById('settingsThemePreview');
    const label=document.getElementById('settingsThemeName');
    if(!select||!preview)return;
    function sync(){const option=select.options[select.selectedIndex];const key=select.value;preview.dataset.theme=key;preview.classList.remove('theme-wall','theme-dumpster','theme-bag','theme-tree','theme-aurora','theme-ocean','theme-sunset','theme-lavender','theme-rose','theme-noir');preview.classList.add('theme-'+key);if(label)label.textContent=option?option.textContent:'';document.body.classList.remove('theme-wall','theme-dumpster','theme-bag','theme-tree','theme-aurora','theme-ocean','theme-sunset','theme-lavender','theme-rose','theme-noir');document.body.classList.add('theme-'+key);}
    select.addEventListener('change',sync);sync();
})();
</script>
</body>
</html>
"""

# ---------------------------------------------------------------------------
# Admin panel templates — read-only overview of all kades and stored messages
# ---------------------------------------------------------------------------
ADMIN_SETUP_HTML = """
<!DOCTYPE html><html lang="fa" dir="rtl"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">
<meta name="theme-color" content="#0b100c"><title>تنظیم پنل مدیریت | فحش‌کده لیمو</title><style>{{ style }}</style>
</head><body class="admin-page"><main class="admin-shell">
<header class="admin-topbar"><a class="admin-brand" href="{{ url_for('home') }}"><span>🍋</span> فحش‌کده لیمو</a><span class="admin-secure-pill">🔒 راه‌اندازی امن</span></header>
<section class="admin-auth-card"><div class="admin-kicker">ADMIN CONFIGURATION</div><div class="admin-large-icon">🛡️</div>
<h1>تنظیمات پنل مدیریت</h1><p>رمز پیش‌فرض پس از ساخت دیتابیس، به‌صورت هش‌شده در همان فایل SQLite ذخیره می‌شود. برای ورود از رمز اولیه استفاده کن و بعد از ورود آن را تغییر بده.</p>
<div class="admin-code-note"><b>رمز اولیه ورود</b><code>admin123</code><small>پس از ورود، از بخش امنیت پنل رمز را به یک عبارت طولانی و غیرقابل حدس تغییر بده.</small></div>
<a class="btn btn-outline btn-full" href="{{ url_for('home') }}">بازگشت به سایت</a></section>
</main></body></html>
"""

ADMIN_LOGIN_HTML = """
<!DOCTYPE html><html lang="fa" dir="rtl"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">
<meta name="theme-color" content="#0b100c"><title>ورود مدیر | فحش‌کده لیمو</title><style>{{ style }}</style>
</head><body class="admin-page"><main class="admin-shell">
<header class="admin-topbar"><a class="admin-brand" href="{{ url_for('home') }}"><span>🍋</span> فحش‌کده لیمو</a><span class="admin-secure-pill">🔐 دسترسی مدیر</span></header>
<section class="admin-auth-card"><div class="admin-kicker">PRIVATE CONTROL CENTER</div><div class="admin-large-icon">🛡️</div>
<h1>ورود به پنل مدیریت</h1><p>این بخش فقط برای مدیر سایت است. رمز پیش‌فرض ورود <b style="color:#e0ff9a">admin123</b> است؛ بعد از ورود، حتماً آن را از بخش «امنیت پنل» تغییر بده.</p>
{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="flash {{ cat }} admin-flash">{{ msg }}</div>{% endfor %}{% endwith %}
<form method="POST" action="{{ url_for('admin_panel') }}" class="admin-login-form">
<input type="hidden" name="csrf_token" value="{{ csrf_token }}">
<label for="adminPassword">رمز مدیریت</label><input id="adminPassword" type="password" name="password" required autocomplete="current-password" placeholder="رمز محرمانه مدیر">
<button class="btn btn-full admin-primary-btn" type="submit">ورود امن به پنل <span>←</span></button>
</form><div class="admin-privacy-note">🔒 نشست مدیر پس از ۱۲ ساعت به‌صورت خودکار منقضی می‌شود.</div>
<a class="admin-back-link" href="{{ url_for('home') }}">بازگشت به صفحه اصلی</a></section>
</main></body></html>
"""

ADMIN_PANEL_HTML = """
<!DOCTYPE html><html lang="fa" dir="rtl"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">
<meta name="theme-color" content="#0b100c"><title>پنل مدیریت | فحش‌کده لیمو</title><style>{{ style }}</style>
</head><body class="admin-page"><main class="admin-shell admin-wide">
<header class="admin-topbar"><a class="admin-brand" href="{{ url_for('home') }}"><span>🍋</span> فحش‌کده لیمو <small>مرکز مدیریت</small></a>
<form method="POST" action="{{ url_for('admin_logout') }}"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><button class="btn btn-outline btn-sm" type="submit">خروج مدیر ↗</button></form></header>
<section class="admin-heading"><div><div class="admin-kicker">PRIVATE CONTROL CENTER</div><h1>پنل مدیریت سایت</h1><p>نمای کلی کده‌ها و پیام‌های ثبت‌شده در سامانه</p></div><span class="admin-secure-pill">● نشست امن مدیر</span></section>
<div class="admin-stats-grid">
<div class="admin-stat"><span>🍋</span><small>کل کده‌ها</small><strong>{{ stats.kades }}</strong></div>
<div class="admin-stat"><span>💬</span><small>کل پیام‌ها</small><strong>{{ stats.messages }}</strong></div>
<div class="admin-stat"><span>📨</span><small>پیام‌های امروز</small><strong>{{ stats.today }}</strong></div>
<div class="admin-stat"><span>⏸️</span><small>کده‌های متوقف</small><strong>{{ stats.paused }}</strong></div>
</div>
{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="flash {{ cat }} admin-flash">{{ msg }}</div>{% endfor %}{% endwith %}
{% if not admin_password_changed %}<div class="admin-default-warning">⚠️ رمز پنل هنوز همان رمز پیش‌فرض <b>admin123</b> است. برای امن‌کردن پیام‌ها، همین حالا از بخش زیر آن را عوض کن.</div>{% endif %}
<section class="admin-toolbar-card admin-password-card"><div class="admin-password-heading"><div><b>🔐 امنیت پنل</b><small>تغییر رمز ورود مدیریت؛ رمز جدید در دیتابیس همین برنامه ذخیره می‌شود.</small></div><span>ذخیره روی دیتابیس</span></div><form method="POST" action="{{ url_for('admin_change_password') }}" class="admin-password-form"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><div><label for="adminCurrentPassword">رمز فعلی</label><input id="adminCurrentPassword" type="password" name="current_password" required autocomplete="current-password" placeholder="رمز فعلی مدیر"></div><div><label for="adminNewPassword">رمز جدید (حداقل ۸ کاراکتر)</label><input id="adminNewPassword" type="password" name="new_password" required minlength="8" maxlength="128" autocomplete="new-password" placeholder="رمز جدید و قوی"></div><div><label for="adminConfirmPassword">تکرار رمز جدید</label><input id="adminConfirmPassword" type="password" name="confirm_password" required minlength="8" maxlength="128" autocomplete="new-password" placeholder="تکرار رمز جدید"></div><button class="btn admin-primary-btn" type="submit">ذخیره رمز جدید</button></form></section>
<section class="admin-toolbar-card"><form class="admin-search-form" method="GET" action="{{ url_for('admin_panel') }}"><label for="adminSearch">جست‌وجو در همه کده‌ها و متن پیام‌ها</label><div class="admin-search-row"><input id="adminSearch" type="search" name="q" value="{{ q }}" placeholder="نام کده، کد اختصاصی یا بخشی از پیام..."><button class="btn admin-primary-btn" type="submit">جست‌وجو</button>{% if q %}<a class="btn btn-outline" href="{{ url_for('admin_panel') }}">پاک کردن</a>{% endif %}</div></form><div class="admin-result-meta">{{ total_kades }} کده پیدا شد <span>صفحه {{ page }} از {{ pages }}</span></div></section>
<section class="admin-kade-list">
{% for kade in kades %}
<article class="admin-kade-card">
<div class="admin-kade-head"><div class="admin-kade-title"><span class="admin-kade-avatar">{{ theme_icons.get(kade.theme, '🍋') }}</span><div><h2>{{ kade.name }}</h2><div class="admin-kade-meta"><code>{{ kade.code }}</code><span>{{ themes.get(kade.theme, kade.theme) }}</span><span>{{ kade.created_at[:16].replace('T',' ') if kade.created_at else '—' }}</span></div></div></div>
<div class="admin-kade-badges"><span class="admin-state {{ 'paused' if kade.is_paused else 'active' }}">{{ 'متوقف' if kade.is_paused else 'فعال' }}</span><span class="admin-count-badge">{{ kade.message_count }} پیام</span></div></div>
{% if kade.bio %}<p class="admin-kade-bio">{{ kade.bio }}</p>{% endif %}
<div class="admin-preview-title">آخرین پیام‌ها</div>
{% if kade.preview_messages %}<div class="admin-preview-list">{% for message in kade.preview_messages %}<div class="admin-preview-message"><span class="admin-message-sticker">{{ message.sticker }}</span><div class="admin-preview-copy"><p>{{ message.content }}</p><small>{% if message.fake_name %}{{ message.fake_name }} · {% endif %}{{ message.created_at[:16].replace('T',' ') if message.created_at else '' }}</small></div><span class="admin-message-flags">{% if message.is_pinned %}📌{% endif %}{% if message.is_archived %}📦{% endif %}</span></div>{% endfor %}</div>{% else %}<div class="admin-no-messages">هنوز پیامی برای این کده ثبت نشده است.</div>{% endif %}
<div class="admin-kade-actions"><a class="btn btn-outline btn-sm" href="{{ url_for('admin_kade_detail', kade_id=kade.id) }}">دیدن همه پیام‌ها و جزئیات ←</a><a class="admin-public-link" href="{{ url_for('public_send', code=kade.code) }}" target="_blank" rel="noopener">صفحه عمومی ↗</a></div>
</article>
{% else %}<div class="admin-empty"><div>🔎</div><h3>موردی پیدا نشد</h3><p>عبارت جست‌وجو را تغییر بده یا فیلتر را پاک کن.</p></div>{% endfor %}
</section>
{% if pages > 1 %}<nav class="admin-pagination" aria-label="صفحه‌بندی">{% if page > 1 %}<a href="{{ url_for('admin_panel', q=q, page=page-1) }}">صفحه قبل</a>{% endif %}<span>{{ page }} / {{ pages }}</span>{% if page < pages %}<a href="{{ url_for('admin_panel', q=q, page=page+1) }}">صفحه بعد</a>{% endif %}</nav>{% endif %}
<footer class="admin-footer">این پنل فقط داده‌های ذخیره‌شده را نمایش می‌دهد؛ رمز عبور مالکان و IP فرستندگان نمایش داده نمی‌شود.</footer>
</main></body></html>
"""

ADMIN_DETAIL_HTML = """
<!DOCTYPE html><html lang="fa" dir="rtl"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">
<meta name="theme-color" content="#0b100c"><title>پیام‌های {{ kade.name }} | پنل مدیریت</title><style>{{ style }}</style>
</head><body class="admin-page"><main class="admin-shell admin-wide">
<header class="admin-topbar"><a class="admin-brand" href="{{ url_for('home') }}"><span>🍋</span> فحش‌کده لیمو <small>مرکز مدیریت</small></a><form method="POST" action="{{ url_for('admin_logout') }}"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><button class="btn btn-outline btn-sm" type="submit">خروج مدیر ↗</button></form></header>
<a class="admin-back-link admin-back-inline" href="{{ url_for('admin_panel') }}">→ بازگشت به فهرست کده‌ها</a>
<section class="admin-heading"><div><div class="admin-kicker">KADE DETAILS</div><h1>{{ kade.name }}</h1><p>کد اختصاصی: <code>{{ kade.code }}</code> · تم: {{ themes.get(kade.theme, kade.theme) }}</p></div><span class="admin-state {{ 'paused' if kade.is_paused else 'active' }}">{{ 'متوقف' if kade.is_paused else 'فعال' }}</span></section>
<div class="admin-detail-summary"><div><small>کل پیام‌ها</small><strong>{{ total_messages }}</strong></div><div><small>پیام‌های سنجاق‌شده</small><strong>{{ pinned_count }}</strong></div><div><small>وضعیت دریافت</small><strong>{{ 'متوقف' if kade.is_paused else 'فعال' }}</strong></div></div>
<section class="admin-toolbar-card"><form class="admin-search-form" method="GET" action="{{ url_for('admin_kade_detail', kade_id=kade.id) }}"><label for="messageSearch">جست‌وجو در پیام‌های این کده</label><div class="admin-search-row"><input id="messageSearch" type="search" name="q" value="{{ q }}" placeholder="متن پیام یا نام نمایشی..."><button class="btn admin-primary-btn" type="submit">جست‌وجو</button>{% if q %}<a class="btn btn-outline" href="{{ url_for('admin_kade_detail', kade_id=kade.id) }}">پاک کردن</a>{% endif %}</div></form><div class="admin-result-meta">{{ filtered_total }} پیام در این نتیجه <span>صفحه {{ page }} از {{ pages }}</span></div></section>
<section class="admin-message-list">{% for message in messages %}<article class="admin-full-message"><div class="admin-full-message-top"><span class="admin-message-sticker">{{ message.sticker }}</span><div><b>{% if message.fake_name %}{{ message.fake_name }}{% else %}فرستنده ناشناس{% endif %}</b><small>{{ message.created_at[:16].replace('T',' ') if message.created_at else '—' }}</small></div><div class="admin-message-flags">{% if message.is_pinned %}<span>📌 سنجاق‌شده</span>{% endif %}{% if message.is_archived %}<span>📦 آرشیو</span>{% endif %}</div></div><p class="admin-full-message-content">{{ message.content }}</p><div class="admin-full-message-foot"><span>{{ categories.get(message.category, message.category) }}</span><span>شناسه پیام #{{ message.id }}</span></div></article>{% else %}<div class="admin-empty"><div>💬</div><h3>پیامی پیدا نشد</h3><p>این کده هنوز پیامی ندارد یا عبارت جست‌وجو نتیجه‌ای نداشته است.</p></div>{% endfor %}</section>
{% if pages > 1 %}<nav class="admin-pagination">{% if page > 1 %}<a href="{{ url_for('admin_kade_detail', kade_id=kade.id, q=q, page=page-1) }}">صفحه قبل</a>{% endif %}<span>{{ page }} / {{ pages }}</span>{% if page < pages %}<a href="{{ url_for('admin_kade_detail', kade_id=kade.id, q=q, page=page+1) }}">صفحه بعد</a>{% endif %}</nav>{% endif %}
<footer class="admin-footer">نمایش فقط‌خواندنی؛ این صفحه امکان تغییر یا حذف پیام‌ها را ندارد.</footer>
</main></body></html>
"""

# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.before_request
def before_request():
    init_db()

@app.route("/")
def home():
    return render_template_string(HOME_HTML, style=BASE_STYLE, themes=THEMES, avatars=AVATARS, theme_icons=THEME_ICONS)

@app.route("/create", methods=["POST"])
def create_kade():
    name = (request.form.get("name") or "").strip()[:25]
    bio = (request.form.get("bio") or "").strip()[:120]
    theme = request.form.get("theme", "wall")
    if theme not in THEMES:
        theme = "wall"
    avatar = request.form.get("avatar", "skull")
    password = request.form.get("password") or ""

    if not name or len(password) < 4:
        flash("اسم و رمز عبور معتبر وارد کن", "error")
        return redirect(url_for("home"))

    code = generate_code()
    db = get_db()
    db.execute(
        """INSERT INTO kades (code, name, bio, owner_password_hash, theme, avatar, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (code, name, bio, hash_password(password), theme, avatar, datetime.utcnow().isoformat())
    )
    db.commit()
    kade_id = db.execute("SELECT id FROM kades WHERE code = ?", (code,)).fetchone()["id"]

    session["kade_id"] = kade_id
    session["kade_code"] = code
    session.permanent = True

    share_url = request.host_url.rstrip("/") + url_for("public_send", code=code)
    return render_template_string(CREATE_SUCCESS_HTML, style=BASE_STYLE, code=code, share_url=share_url, theme=theme, themes=THEMES)

@app.route("/login", methods=["POST"])
def owner_login():
    code = (request.form.get("code") or "").strip().upper()
    password = request.form.get("password") or ""

    db = get_db()
    kade = db.execute("SELECT * FROM kades WHERE code = ?", (code,)).fetchone()
    if not kade or not verify_password(kade["owner_password_hash"], password):
        flash("کد یا رمز اشتباهه", "error")
        return redirect(url_for("home"))

    session["kade_id"] = kade["id"]
    session["kade_code"] = kade["code"]
    session.permanent = True
    return redirect(url_for("owner_dashboard", code=code))

@app.route("/logout")
def logout():
    session.clear()
    flash("خارج شدی", "success")
    return redirect(url_for("home"))

@app.route("/u/<code>")
def public_send(code):
    code = code.upper()
    db = get_db()
    kade = db.execute("SELECT * FROM kades WHERE code = ?", (code,)).fetchone()
    if not kade:
        abort(404)
    return render_template_string(
        PUBLIC_SEND_HTML, style=BASE_STYLE, kade=kade,
        stickers=STICKERS, categories=CATEGORIES, avatars=AVATARS, themes=THEMES
    )

@app.route("/u/<code>", methods=["POST"])
def send_message(code):
    code = code.upper()
    db = get_db()
    kade = db.execute("SELECT * FROM kades WHERE code = ?", (code,)).fetchone()
    if not kade:
        abort(404)

    if kade["is_paused"]:
        flash("این جنده خونه فعلاً فحش قبول نمی‌کنه", "error")
        return redirect(url_for("public_send", code=code))

    if not check_rate_limit(code):
        flash(f"یه کم صبر کن (حدود {RATE_LIMIT_SECONDS} ثانیه)", "error")
        return redirect(url_for("public_send", code=code))

    content = (request.form.get("content") or "").strip()[:500]
    category = request.form.get("category", "classic")
    sticker = request.form.get("sticker", "🔥")[:4]
    fake_name = (request.form.get("fake_name") or "").strip()[:30]

    if not content:
        flash("متن فحش خالی نباشه", "error")
        return redirect(url_for("public_send", code=code))

    db.execute(
        """INSERT INTO messages (kade_id, content, category, sticker, fake_name, created_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (kade["id"], content, category, sticker, fake_name, datetime.utcnow().isoformat())
    )
    db.commit()
    flash("فحشت ارسال شد 💣", "success")
    return redirect(url_for("public_send", code=code))

@app.route("/dashboard/<code>")
@login_required
def owner_dashboard(code):
    code = code.upper()
    if session.get("kade_code") != code:
        flash("دسترسی نداری", "error")
        return redirect(url_for("home"))

    filter_type = request.args.get("filter", "all")
    db = get_db()
    kade = db.execute("SELECT * FROM kades WHERE code = ?", (code,)).fetchone()
    if not kade:
        abort(404)

    if filter_type == "pinned":
        messages = db.execute(
            """SELECT * FROM messages WHERE kade_id = ? AND is_pinned = 1 AND is_archived = 0
               ORDER BY created_at DESC LIMIT 200""", (kade["id"],)
        ).fetchall()
    elif filter_type == "archived":
        messages = db.execute(
            """SELECT * FROM messages WHERE kade_id = ? AND is_archived = 1
               ORDER BY created_at DESC LIMIT 200""", (kade["id"],)
        ).fetchall()
    else:
        messages = db.execute(
            """SELECT * FROM messages WHERE kade_id = ? AND is_archived = 0
               ORDER BY is_pinned DESC, created_at DESC LIMIT 200""", (kade["id"],)
        ).fetchall()

    total = db.execute("SELECT COUNT(*) AS c FROM messages WHERE kade_id = ?", (kade["id"],)).fetchone()["c"]
    pinned = db.execute(
        "SELECT COUNT(*) AS c FROM messages WHERE kade_id = ? AND is_pinned = 1", (kade["id"],)
    ).fetchone()["c"]

    share_url = request.host_url.rstrip("/") + url_for("public_send", code=code)
    share_text = f"بیا به جنده خونه من فحش بده 🔥 {share_url}"

    return render_template_string(
        DASHBOARD_HTML, style=BASE_STYLE, kade=kade, messages=messages,
        total=total, pinned=pinned, share_url=share_url, share_text=share_text,
        categories=CATEGORIES, avatars=AVATARS, filter=filter_type, themes=THEMES
    )

@app.route("/settings/<code>", methods=["GET", "POST"])
@login_required
def settings(code):
    code = code.upper()
    if session.get("kade_code") != code:
        abort(403)
    db = get_db()
    kade = db.execute("SELECT * FROM kades WHERE code = ?", (code,)).fetchone()
    if not kade:
        abort(404)

    if request.method == "POST":
        name = (request.form.get("name") or "").strip()[:25]
        bio = (request.form.get("bio") or "").strip()[:120]
        theme = request.form.get("theme", "wall")
        if theme not in THEMES:
            theme = kade["theme"] if kade["theme"] in THEMES else "wall"
        avatar = request.form.get("avatar", "skull")
        password = request.form.get("password") or ""

        if not name:
            flash("اسم نمی‌تونه خالی باشه", "error")
        else:
            if password and len(password) >= 4:
                db.execute(
                    """UPDATE kades SET name=?, bio=?, theme=?, avatar=?, owner_password_hash=? WHERE code=?""",
                    (name, bio, theme, avatar, hash_password(password), code)
                )
            else:
                db.execute(
                    """UPDATE kades SET name=?, bio=?, theme=?, avatar=? WHERE code=?""",
                    (name, bio, theme, avatar, code)
                )
            db.commit()
            flash("تغییرات ذخیره شد", "success")
            return redirect(url_for("owner_dashboard", code=code))

    return render_template_string(
        SETTINGS_HTML, style=BASE_STYLE, kade=kade, themes=THEMES, avatars=AVATARS
    )

@app.route("/toggle-pause/<code>", methods=["POST"])
@login_required
def toggle_pause(code):
    code = code.upper()
    if session.get("kade_code") != code:
        abort(403)
    db = get_db()
    kade = db.execute("SELECT is_paused FROM kades WHERE code = ?", (code,)).fetchone()
    if kade:
        new_val = 0 if kade["is_paused"] else 1
        db.execute("UPDATE kades SET is_paused = ? WHERE code = ?", (new_val, code))
        db.commit()
        flash("وضعیت دریافت تغییر کرد", "success")
    return redirect(url_for("owner_dashboard", code=code))

@app.route("/pin/<int:msg_id>", methods=["POST"])
@login_required
def toggle_pin(msg_id):
    db = get_db()
    msg = db.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
    if not msg or msg["kade_id"] != session.get("kade_id"):
        abort(403)
    new_val = 0 if msg["is_pinned"] else 1
    db.execute("UPDATE messages SET is_pinned = ? WHERE id = ?", (new_val, msg_id))
    db.commit()
    return redirect(url_for("owner_dashboard", code=session["kade_code"]))

@app.route("/archive/<int:msg_id>", methods=["POST"])
@login_required
def toggle_archive(msg_id):
    db = get_db()
    msg = db.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
    if not msg or msg["kade_id"] != session.get("kade_id"):
        abort(403)
    new_val = 0 if msg["is_archived"] else 1
    db.execute("UPDATE messages SET is_archived = ? WHERE id = ?", (new_val, msg_id))
    db.commit()
    return redirect(url_for("owner_dashboard", code=session["kade_code"]))

@app.route("/delete/<int:msg_id>", methods=["POST"])
@login_required
def delete_message(msg_id):
    db = get_db()
    msg = db.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
    if not msg or msg["kade_id"] != session.get("kade_id"):
        abort(403)
    db.execute("DELETE FROM messages WHERE id = ?", (msg_id,))
    db.commit()
    flash("پیام حذف شد", "success")
    return redirect(url_for("owner_dashboard", code=session["kade_code"]))

@app.after_request
def protect_admin_responses(response):
    """Do not let browsers or shared caches retain private admin pages."""
    if request.path.startswith("/admin-panel"):
        response.headers["Cache-Control"] = "no-store, private, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"
        response.headers["Referrer-Policy"] = "same-origin"
    return response


@app.route("/admin-panel", methods=["GET", "POST"])
def admin_panel():
    """Private, read-only overview of every kade and its stored messages."""
    if request.method == "POST" and not admin_session_valid():
        expected_csrf = session.get("admin_login_csrf", "")
        submitted_csrf = request.form.get("csrf_token", "")
        if not expected_csrf or not hmac.compare_digest(expected_csrf, submitted_csrf):
            flash("درخواست معتبر نیست؛ صفحه را تازه‌سازی کن.", "error")
        else:
            db = get_db()
            client_ip = get_client_ip()
            now = datetime.utcnow()
            guard = db.execute(
                "SELECT failure_count, blocked_until FROM admin_login_guards WHERE ip = ?",
                (client_ip,)
            ).fetchone()
            is_locked = False
            if guard and guard["blocked_until"]:
                try:
                    is_locked = datetime.fromisoformat(guard["blocked_until"]) > now
                except ValueError:
                    is_locked = False
            if is_locked:
                flash("تلاش‌های ورود زیاد بوده؛ ۱۵ دقیقه دیگر دوباره امتحان کن.", "error")
            else:
                submitted_password = request.form.get("password", "")
                stored_admin_hash = get_admin_password_hash()
                if stored_admin_hash and verify_password(stored_admin_hash, submitted_password):
                    db.execute("DELETE FROM admin_login_guards WHERE ip = ?", (client_ip,))
                    db.commit()
                    # Start a clean, dedicated admin session.
                    session.clear()
                    session["admin_authenticated"] = True
                    session["admin_login_at"] = time.time()
                    session["admin_csrf"] = secrets.token_urlsafe(32)
                    session.permanent = True
                    return redirect(url_for("admin_panel"))
                failures = (guard["failure_count"] if guard else 0) + 1
                blocked_until = (now + timedelta(minutes=15)).isoformat() if failures >= 5 else None
                if blocked_until:
                    failures = 0
                db.execute(
                    """INSERT INTO admin_login_guards (ip, failure_count, blocked_until) VALUES (?, ?, ?)
                       ON CONFLICT(ip) DO UPDATE SET failure_count = excluded.failure_count,
                       blocked_until = excluded.blocked_until""",
                    (client_ip, failures, blocked_until)
                )
                db.commit()
                flash("رمز مدیریت اشتباه است." if not blocked_until else "۵ تلاش ناموفق؛ ورود از این IP برای ۱۵ دقیقه مسدود شد.", "error")

    if not admin_session_valid():
        csrf_token = session.get("admin_login_csrf")
        if not csrf_token:
            csrf_token = secrets.token_urlsafe(32)
            session["admin_login_csrf"] = csrf_token
        return render_template_string(
            ADMIN_LOGIN_HTML, style=BASE_STYLE, csrf_token=csrf_token
        )

    db = get_db()
    q = (request.args.get("q") or "").strip()[:100]
    try:
        page = max(1, int(request.args.get("page", "1")))
    except (TypeError, ValueError):
        page = 1
    per_page = 12
    where_sql = ""
    where_params = []
    if q:
        pattern = f"%{q}%"
        where_sql = """WHERE (k.name LIKE ? OR k.code LIKE ? OR EXISTS (
            SELECT 1 FROM messages sm WHERE sm.kade_id = k.id AND sm.content LIKE ?
        ))"""
        where_params = [pattern, pattern, pattern]

    total_kades = db.execute(
        "SELECT COUNT(*) AS c FROM kades k " + where_sql, where_params
    ).fetchone()["c"]
    pages = max(1, (total_kades + per_page - 1) // per_page)
    page = min(page, pages)
    offset = (page - 1) * per_page
    rows = db.execute(
        """SELECT k.id, k.code, k.name, k.bio, k.theme, k.avatar, k.is_paused, k.created_at,
                  COUNT(m.id) AS message_count, MAX(m.created_at) AS last_message_at
           FROM kades k LEFT JOIN messages m ON m.kade_id = k.id
           """ + where_sql + " GROUP BY k.id ORDER BY k.created_at DESC LIMIT ? OFFSET ?",
        where_params + [per_page, offset]
    ).fetchall()

    kades_view = []
    for row in rows:
        item = dict(row)
        item["preview_messages"] = db.execute(
            """SELECT id, content, sticker, fake_name, is_pinned, is_archived, created_at
               FROM messages WHERE kade_id = ? ORDER BY created_at DESC, id DESC LIMIT 3""",
            (item["id"],)
        ).fetchall()
        kades_view.append(item)

    stats_row = db.execute("""SELECT
        (SELECT COUNT(*) FROM kades) AS kades,
        (SELECT COUNT(*) FROM messages) AS messages,
        (SELECT COUNT(*) FROM kades WHERE is_paused = 1) AS paused,
        (SELECT COUNT(*) FROM messages WHERE date(created_at) = date('now')) AS today
    """).fetchone()
    csrf_token = session.get("admin_csrf", "")
    return render_template_string(
        ADMIN_PANEL_HTML, style=BASE_STYLE, stats=stats_row, kades=kades_view,
        q=q, page=page, pages=pages, total_kades=total_kades,
        themes=THEMES, theme_icons=THEME_ICONS, csrf_token=csrf_token,
        admin_password_changed=get_admin_password_changed()
    )


@app.route("/admin-panel/change-password", methods=["POST"])
@admin_required
def admin_change_password():
    """Change the administrator password and persist its hash in app_settings."""
    expected_csrf = session.get("admin_csrf", "")
    submitted_csrf = request.form.get("csrf_token", "")
    if not expected_csrf or not hmac.compare_digest(expected_csrf, submitted_csrf):
        abort(400)

    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")
    stored_hash = get_admin_password_hash()

    if not stored_hash or not verify_password(stored_hash, current_password):
        flash("رمز فعلی درست نیست.", "error")
    elif len(new_password) < 8:
        flash("رمز جدید باید حداقل ۸ کاراکتر باشد.", "error")
    elif len(new_password) > 128:
        flash("رمز جدید بیش از حد طولانی است.", "error")
    elif not hmac.compare_digest(new_password, confirm_password):
        flash("تکرار رمز جدید با آن مطابقت ندارد.", "error")
    elif hmac.compare_digest(current_password, new_password):
        flash("رمز جدید باید با رمز فعلی متفاوت باشد.", "error")
    else:
        save_admin_password(new_password)
        # Rotate the CSRF token after a credential change while keeping the
        # current authenticated session alive.
        session["admin_csrf"] = secrets.token_urlsafe(32)
        session["admin_login_at"] = time.time()
        flash("رمز مدیریت با موفقیت تغییر کرد و در دیتابیس ذخیره شد. 🍋", "success")
    return redirect(url_for("admin_panel"))


@app.route("/admin-panel/logout", methods=["POST"])
@admin_required
def admin_logout():
    expected_csrf = session.get("admin_csrf", "")
    submitted_csrf = request.form.get("csrf_token", "")
    if not expected_csrf or not hmac.compare_digest(expected_csrf, submitted_csrf):
        abort(400)
    session.pop("admin_authenticated", None)
    session.pop("admin_login_at", None)
    session.pop("admin_csrf", None)
    flash("از پنل مدیریت خارج شدی.", "success")
    return redirect(url_for("admin_panel"))


@app.route("/admin-panel/kade/<int:kade_id>")
@admin_required
def admin_kade_detail(kade_id):
    db = get_db()
    kade = db.execute(
        "SELECT id, code, name, bio, theme, avatar, is_paused, created_at FROM kades WHERE id = ?",
        (kade_id,)
    ).fetchone()
    if not kade:
        abort(404)

    q = (request.args.get("q") or "").strip()[:100]
    try:
        page = max(1, int(request.args.get("page", "1")))
    except (TypeError, ValueError):
        page = 1
    per_page = 30
    where_sql = "WHERE kade_id = ?"
    params = [kade_id]
    if q:
        where_sql += " AND (content LIKE ? OR fake_name LIKE ?)"
        params.extend([f"%{q}%", f"%{q}%"])
    filtered_total = db.execute(
        "SELECT COUNT(*) AS c FROM messages " + where_sql, params
    ).fetchone()["c"]
    total_messages = db.execute(
        "SELECT COUNT(*) AS c FROM messages WHERE kade_id = ?", (kade_id,)
    ).fetchone()["c"]
    pinned_count = db.execute(
        "SELECT COUNT(*) AS c FROM messages WHERE kade_id = ? AND is_pinned = 1", (kade_id,)
    ).fetchone()["c"]
    pages = max(1, (filtered_total + per_page - 1) // per_page)
    page = min(page, pages)
    messages = db.execute(
        "SELECT id, content, category, sticker, fake_name, is_pinned, is_archived, created_at "
        + where_sql + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
        params + [per_page, (page - 1) * per_page]
    ).fetchall()
    return render_template_string(
        ADMIN_DETAIL_HTML, style=BASE_STYLE, kade=kade, messages=messages,
        total_messages=total_messages, pinned_count=pinned_count,
        filtered_total=filtered_total, q=q, page=page, pages=pages,
        themes=THEMES, categories=CATEGORIES,
        csrf_token=session.get("admin_csrf", "")
    )


@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "FoshKade"})

# ---------------------------------------------------------------------------
# Lemon UI — premium responsive landing page and consistent application skin
# This must run before app.run(); otherwise direct execution starts the server
# before these template styles are appended.
# ---------------------------------------------------------------------------
BASE_STYLE += r"""
:root{color-scheme:dark;--lemon:#dcff72;--lemon-2:#bdea45;--ink:#f5f8ee;--muted-ink:#9ca99a;--glass-line:rgba(255,255,255,.12)}
html{scroll-behavior:smooth;scroll-padding-top:90px}
body{overflow-x:hidden;font-family:'Vazirmatn',system-ui,sans-serif}
button,a,input,textarea,select{font-family:inherit}
button,a,.btn,.card,.message-card,.stat,.filter-btn,.sticker-btn,input,textarea,select{transition:transform .24s cubic-bezier(.2,.8,.2,1),background .24s ease,border-color .24s ease,box-shadow .24s ease,filter .24s ease}
button:focus-visible,a:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{outline:2px solid var(--lemon);outline-offset:3px}
.btn:hover,.filter-btn:hover,.sticker-btn:hover{transform:translateY(-2px)}
.btn:active,.filter-btn:active,.sticker-btn:active{transform:scale(.97)}
.btn:disabled{opacity:.55;cursor:not-allowed}
@keyframes lemonRise{from{opacity:0;transform:translateY(18px)}to{opacity:1;transform:translateY(0)}}
@keyframes lemonFloat{0%,100%{transform:translateY(0) rotate(-5deg)}50%{transform:translateY(-13px) rotate(-2deg)}}
@keyframes pulseLemon{50%{box-shadow:0 0 0 10px rgba(220,255,114,0)}}
@keyframes orbitSpin{to{transform:rotate(360deg)}}
@keyframes glowBreath{50%{opacity:.65;transform:scale(1.12)}}
@keyframes chipFloat{50%{transform:translateY(-10px) rotate(-1deg)}}
@keyframes screenSwap{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}
@keyframes shimmer{0%{background-position:0% 50%}100%{background-position:200% 50%}}

/* Landing canvas */
.landing-page{position:relative;min-height:100vh;background:radial-gradient(ellipse at 78% 2%,rgba(194,239,70,.12),transparent 38rem),radial-gradient(ellipse at 8% 43%,rgba(63,178,139,.12),transparent 36rem),radial-gradient(ellipse at 51% 100%,rgba(114,92,255,.07),transparent 44rem),#080d0b;color:#f5f8ee;font-size:15px}
.ambient{position:absolute;z-index:0;pointer-events:none;border-radius:50%;filter:blur(75px);opacity:.20;animation:glowBreath 9s ease-in-out infinite}
.ambient-a{width:280px;height:280px;top:230px;left:-120px;background:#a3d934}.ambient-b{width:340px;height:340px;top:850px;right:-170px;background:#277f64;animation-delay:-3s}.ambient-c{width:230px;height:230px;top:1500px;left:12%;background:#7463c7;animation-delay:-5s}
.landing-shell{position:relative;z-index:1;width:min(1220px,calc(100% - 52px));margin:0 auto;padding:20px 0 28px}
.glass-panel{background:linear-gradient(145deg,rgba(255,255,255,.075),rgba(255,255,255,.024));border:1px solid var(--glass-line);box-shadow:0 22px 70px rgba(0,0,0,.24),inset 0 1px rgba(255,255,255,.07);backdrop-filter:blur(24px);-webkit-backdrop-filter:blur(24px)}
.topbar{position:sticky;top:12px;z-index:50;height:72px;border-radius:22px;padding:0 22px;display:flex;align-items:center;justify-content:space-between;animation:lemonRise .55s both}
.brand{display:flex;align-items:center;gap:10px;color:#f7f9f0;font-size:1.12rem;font-weight:850;white-space:nowrap}.brand b{color:var(--lemon)}.brand-mark{display:grid;place-items:center;width:40px;height:40px;border-radius:14px;background:linear-gradient(145deg,rgba(220,255,114,.18),rgba(220,255,114,.05));font-size:1.35rem;box-shadow:0 0 26px rgba(220,255,114,.10)}
.desktop-nav{display:flex;align-items:center;gap:33px}.desktop-nav a{color:#aeb8a9;font-size:.84rem;font-weight:650}.desktop-nav a:hover{color:var(--lemon)}
.nav-login{display:inline-flex;align-items:center;gap:13px;color:#f3f6eb;border:1px solid rgba(255,255,255,.15);background:rgba(255,255,255,.055);border-radius:15px;padding:11px 16px;font-size:.82rem;font-weight:750;cursor:pointer;backdrop-filter:blur(12px)}.nav-login b{color:var(--lemon);font-size:1.1rem}.nav-login:hover{background:rgba(220,255,114,.10);border-color:rgba(220,255,114,.32);transform:translateY(-2px)}
.landing-flash{max-width:600px;margin:16px auto 0}
.hero-section{min-height:660px;display:grid;grid-template-columns:1.04fr .96fr;align-items:center;gap:24px;padding:54px 5.2% 36px;direction:rtl}.hero-copy{position:relative;z-index:5;animation:lemonRise .75s .08s both}.eyebrow{display:inline-flex;align-items:center;gap:10px;color:#dce6cf;font-size:.82rem;font-weight:700;background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.10);border-radius:100px;padding:10px 15px}.pulse-dot{width:7px;height:7px;border-radius:50%;background:var(--lemon);box-shadow:0 0 0 5px rgba(220,255,114,.10);animation:pulseLemon 1.8s infinite}
.hero-copy h1{font-size:clamp(2.75rem,5.4vw,5rem);line-height:1.34;letter-spacing:-2.2px;margin:26px 0 17px;font-weight:900;color:#f8f9f3}.hero-copy h1 span{background:linear-gradient(105deg,#eaffaa 2%,#d5fa70 48%,#9fe8ba 100%);background-clip:text;-webkit-background-clip:text;-webkit-text-fill-color:transparent;filter:drop-shadow(0 7px 25px rgba(200,242,100,.10))}.hero-description{max-width:560px;color:#aeb9ac;font-size:1rem;line-height:2.2}.hero-actions{display:flex;gap:12px;flex-wrap:wrap;margin-top:29px}.btn-primary-glass,.btn-secondary-glass{display:inline-flex;align-items:center;justify-content:center;gap:10px;border-radius:16px;min-height:55px;padding:13px 22px;font-weight:850;font-size:.91rem;cursor:pointer}.btn-primary-glass{color:#15200a;background:linear-gradient(135deg,#edffb4 0%,#d8fb75 48%,#bfe94d 100%);border:1px solid rgba(255,255,255,.55);box-shadow:0 12px 32px rgba(186,225,73,.19),inset 0 1px rgba(255,255,255,.86)}.btn-primary-glass:hover{filter:brightness(1.06);box-shadow:0 16px 42px rgba(186,225,73,.28);transform:translateY(-3px)}.btn-secondary-glass{color:#f0f4e9;background:rgba(255,255,255,.055);border:1px solid rgba(255,255,255,.17);backdrop-filter:blur(16px);box-shadow:inset 0 1px rgba(255,255,255,.04)}.btn-secondary-glass:hover{background:rgba(255,255,255,.105);border-color:rgba(255,255,255,.27);transform:translateY(-3px)}.hero-actions .btn span{font-size:1.12rem}.login-icon{color:var(--lemon)}
.hero-proof{display:flex;align-items:center;gap:15px;flex-wrap:wrap;margin-top:25px;color:#89978a;font-size:.77rem}.proof-item{display:flex;align-items:center;gap:8px}.proof-icon{color:var(--lemon);font-size:1.05rem}.hero-proof>i{height:4px;width:4px;border-radius:50%;background:#647165}.hero-scroll{display:flex;align-items:center;gap:11px;color:#69796b;font-size:.72rem;margin-top:44px}.scroll-line{height:1px;width:37px;background:linear-gradient(90deg,var(--lemon),transparent)}

/* Product-in-phone visual */
.phone-stage{height:560px;position:relative;display:flex;align-items:center;justify-content:center;isolation:isolate;direction:ltr;animation:lemonRise .9s .15s both}.stage-glow{position:absolute;width:390px;height:390px;border-radius:50%;background:radial-gradient(circle,rgba(195,241,75,.19),rgba(77,170,120,.08) 42%,transparent 70%);filter:blur(13px);animation:glowBreath 5.5s ease-in-out infinite}.stage-ring{position:absolute;border:1px solid rgba(220,255,114,.13);border-radius:50%;pointer-events:none}.ring-a{width:470px;height:470px;animation:orbitSpin 34s linear infinite}.ring-a:before,.ring-b:before{content:"";position:absolute;width:8px;height:8px;border-radius:50%;background:var(--lemon);box-shadow:0 0 18px var(--lemon);top:18%;left:12%}.ring-b{width:390px;height:390px;border-color:rgba(255,255,255,.07);border-style:dashed;animation:orbitSpin 48s linear infinite reverse}.ring-b:before{background:#b7e9cf;box-shadow:0 0 16px #b7e9cf;top:76%;left:90%}.orbit-dot{position:absolute;width:6px;height:6px;border-radius:50%;background:#dfff8d;box-shadow:0 0 18px #dfff8d}.dot-a{top:16%;right:18%}.dot-b{bottom:16%;left:17%;background:#8be2bd;box-shadow:0 0 18px #8be2bd}
.device-wrap{position:relative;z-index:2;transform:rotate(-5deg);animation:lemonFloat 6s ease-in-out infinite}.device-shadow{position:absolute;inset:22px -18px -25px;background:#000;filter:blur(34px);opacity:.54;border-radius:55px}.phone-device{position:relative;width:282px;height:535px;padding:8px;border-radius:43px;background:linear-gradient(145deg,#777f73,#171d19 17%,#323c32 45%,#0c100e 75%,#68725e);box-shadow:0 28px 72px rgba(0,0,0,.55),inset 0 0 0 1px rgba(255,255,255,.45),inset 0 0 0 3px rgba(0,0,0,.7)}.phone-bezel{width:100%;height:100%;padding:5px;border-radius:36px;background:#050806;overflow:hidden}.phone-screen{height:100%;position:relative;border-radius:31px;overflow:hidden;background:linear-gradient(180deg,#f7faef,#edf2e4);color:#1a2818;direction:rtl;padding:14px 13px 0}.phone-status{direction:ltr;display:flex;justify-content:space-between;font-size:9px;font-weight:900;color:#182318;padding:1px 7px 0}.phone-dynamic-island{position:absolute;top:7px;left:50%;transform:translateX(-50%);height:18px;width:76px;border-radius:20px;background:#080b09}.app-topline{height:37px;display:flex;align-items:center;justify-content:space-between;margin:13px 1px 9px}.app-brand{display:flex;align-items:center;gap:6px;font-size:13px;font-weight:900}.app-brand span{display:grid;place-items:center;width:24px;height:24px;border-radius:8px;background:#e4f6b9;font-size:14px}.app-menu{font-size:16px;letter-spacing:1px;color:#5d6a55}.demo-screen{display:none;min-height:350px;animation:screenSwap .35s ease both}.demo-screen.active{display:block}.app-greeting{padding:6px 4px 14px}.app-greeting small{color:#71815d;font-size:9px;font-weight:800}.app-greeting h3{font-size:18px;font-weight:900;margin:3px 0;color:#25351f}.app-greeting p{font-size:9px;color:#819077;line-height:1.7}.phone-create-card,.phone-share-card{border:1px solid #dce7cf;border-radius:17px;background:rgba(255,255,255,.78);padding:12px;box-shadow:0 8px 18px rgba(70,92,47,.07)}.preview-label{font-size:8px;color:#829176;margin-bottom:9px}.mini-profile{display:flex;align-items:center;gap:9px}.mini-avatar{width:39px;height:39px;border-radius:13px;background:linear-gradient(135deg,#f3f9de,#d9edb0);display:grid;place-items:center;font-size:21px}.mini-profile b{display:block;font-size:10px;color:#293824}.mini-profile small{font-size:8px;color:#88957c}.mini-divider{height:1px;background:#e8eee1;margin:12px 0}.mini-setting{display:flex;justify-content:space-between;font-size:8px;color:#819078;margin:9px 0}.mini-setting b{color:#40513a}.mini-setting .green-text{color:#57944d}.phone-primary-button{display:flex;align-items:center;justify-content:center;gap:8px;height:35px;margin-top:12px;border-radius:11px;background:linear-gradient(135deg,#dfff9b,#c8ee72);color:#253519;font-size:9px;font-weight:900;box-shadow:0 5px 12px rgba(145,184,60,.17)}.phone-hint{font-size:8px;text-align:center;color:#839078;margin-top:11px}.phone-share-card{text-align:center;padding:16px 12px}.share-illustration{width:53px;height:53px;border-radius:18px;display:grid;place-items:center;background:#f0f7df;margin:0 auto 11px;font-size:25px}.phone-share-card>b{font-size:11px;display:block}.fake-link{margin-top:10px;padding:9px 6px;border:1px dashed #cbdab7;border-radius:9px;color:#738467;font-size:9px;direction:ltr}.share-caption{font-size:8px;color:#87947b;margin-top:9px}.inbox-summary{display:flex;align-items:center;justify-content:space-between;background:#e3f0d1;border-radius:13px;padding:10px 12px;margin-bottom:10px}.inbox-summary b{font-size:21px;display:block;line-height:1}.inbox-summary small{font-size:8px;color:#77866c}.inbox-summary>span{font-size:8px;color:#4d8a42;background:#f7fbed;padding:5px 7px;border-radius:20px}.phone-message{background:#fff;border:1px solid #e1e9d9;border-radius:13px;padding:10px;margin-bottom:8px;box-shadow:0 5px 13px rgba(52,72,39,.04)}.message-meta{display:flex;justify-content:space-between;align-items:center;color:#75836d;font-size:8px}.message-meta small{color:#a1aa99}.phone-message p{font-size:9px;line-height:1.8;color:#33442e;margin:8px 0 4px}.message-reaction{font-size:9px;color:#8d9a80}.second-message{opacity:.85}.phone-bottom-nav{position:absolute;bottom:8px;left:13px;right:13px;height:41px;border-top:1px solid #dfe8d7;background:rgba(248,251,242,.94);display:flex;justify-content:space-around;align-items:center;color:#84917a;font-size:14px}.phone-bottom-nav span{display:flex;flex-direction:column;align-items:center;gap:1px}.phone-bottom-nav small{font-size:7px}.phone-bottom-nav .nav-active{color:#68983e}
.float-chip{position:absolute;z-index:4;display:flex;align-items:center;gap:10px;padding:11px 14px;border-radius:16px;border:1px solid rgba(255,255,255,.17);background:rgba(20,29,21,.82);box-shadow:0 15px 40px rgba(0,0,0,.30);backdrop-filter:blur(18px);color:#f0f6e7;animation:chipFloat 4.8s ease-in-out infinite}.float-chip>span:first-child{display:grid;place-items:center;width:35px;height:35px;border-radius:12px;background:rgba(220,255,114,.12);font-size:18px}.float-chip b{display:block;font-size:10px}.float-chip small{display:block;color:#96a58d;font-size:8px;margin-top:3px}.chip-top{top:80px;right:0}.chip-bottom{bottom:78px;left:0;animation-delay:-2s}.chip-bottom>span:first-child{background:rgba(112,210,183,.15)}.float-chip em{font-style:normal;background:#dfff8d;color:#1d2b13;width:18px;height:18px;border-radius:50%;display:grid;place-items:center;font-size:9px;font-weight:900;margin-right:2px}
.demo-controls{position:absolute;z-index:5;bottom:-1px;left:50%;transform:translateX(-50%);width:min(390px,95%);padding:12px 14px;border-radius:18px;background:rgba(18,27,20,.86);border:1px solid rgba(255,255,255,.13);box-shadow:0 16px 42px rgba(0,0,0,.25);backdrop-filter:blur(18px)}.demo-caption{display:flex;justify-content:space-between;align-items:center;color:#80917d;font-size:8px;margin-bottom:9px}.demo-caption b{color:#e3f4c4;font-size:9px}.demo-tabs{display:grid;grid-template-columns:repeat(3,1fr);gap:6px}.demo-tab{border:1px solid transparent;border-radius:10px;background:rgba(255,255,255,.045);padding:8px 4px;color:#a7b29e;font-size:9px;cursor:pointer}.demo-tab i{font-style:normal;display:inline-grid;place-items:center;width:17px;height:17px;border-radius:6px;background:rgba(255,255,255,.07);margin-left:4px}.demo-tab.active{background:rgba(220,255,114,.12);border-color:rgba(220,255,114,.28);color:#e5f6bf}.demo-tab.active i{background:var(--lemon);color:#1d2a12}
.trust-strip{min-height:77px;border-radius:19px;padding:14px 22px;display:flex;align-items:center;justify-content:center;gap:22px;flex-wrap:wrap;color:#9eab9d;font-size:.79rem}.trust-strip>span{color:#738073}.trust-strip>i{height:4px;width:4px;border-radius:50%;background:rgba(220,255,114,.5)}.trust-strip b{font-size:.78rem;color:#d0dcc8;font-weight:700}
.features-section{padding:105px 1% 80px}.section-heading{text-align:center;margin-bottom:34px}.section-kicker{font-size:.76rem;letter-spacing:.2px;color:var(--lemon);font-weight:850}.section-heading h2{font-size:clamp(1.65rem,3.4vw,2.55rem);margin:9px 0 8px;color:#f2f6ec;letter-spacing:-.8px}.section-heading p{font-size:.88rem;color:#909d8f}.feature-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}.feature-card{position:relative;overflow:hidden;min-height:228px;border-radius:22px;padding:23px 21px;transition:transform .3s,border-color .3s,box-shadow .3s}.feature-card:after{content:"";position:absolute;width:130px;height:130px;border-radius:50%;bottom:-90px;left:-55px;background:rgba(220,255,114,.07);filter:blur(18px);transition:transform .4s}.feature-card:hover{transform:translateY(-8px);border-color:rgba(220,255,114,.28);box-shadow:0 24px 55px rgba(0,0,0,.28)}.feature-card:hover:after{transform:scale(2)}.feature-icon{width:48px;height:48px;display:grid;place-items:center;border-radius:15px;font-size:1.35rem;border:1px solid rgba(255,255,255,.08)}.icon-lemon{background:rgba(220,255,114,.12)}.icon-violet{background:rgba(174,145,255,.12)}.icon-mint{background:rgba(103,216,174,.12)}.icon-pink{background:rgba(255,136,179,.12)}.feature-number{position:absolute;top:25px;left:22px;color:rgba(220,255,114,.38);font-size:.72rem;font-weight:900}.feature-card h3{font-size:.98rem;margin:17px 0 8px;color:#edf2e7}.feature-card p{position:relative;z-index:1;color:#98a596;font-size:.79rem;line-height:2}.feature-line{height:2px;width:34px;background:linear-gradient(90deg,var(--lemon),transparent);margin-top:17px;border-radius:4px}
.how-section{padding:70px 5.2%;border-radius:28px;background:linear-gradient(110deg,rgba(220,255,114,.055),rgba(255,255,255,.018) 55%,rgba(108,211,171,.04));border:1px solid rgba(255,255,255,.07);display:grid;grid-template-columns:1fr 1fr;gap:60px;align-items:center}.how-copy h2{font-size:clamp(1.8rem,3.7vw,2.7rem);line-height:1.5;margin:12px 0;color:#f2f5e9}.how-copy h2 em{font-style:normal;color:var(--lemon)}.how-copy>p{font-size:.88rem;line-height:2.1;color:#9aa797;max-width:440px;margin-bottom:24px}.steps-list{display:flex;flex-direction:column;gap:12px}.step-row{display:flex;align-items:center;gap:15px;padding:17px 18px;border:1px solid rgba(255,255,255,.08);border-radius:17px;background:rgba(9,15,11,.37);transition:transform .25s,border-color .25s}.step-row:hover{transform:translateX(-5px);border-color:rgba(220,255,114,.24)}.step-index{flex:0 0 38px;height:38px;border-radius:12px;display:grid;place-items:center;background:rgba(220,255,114,.12);color:var(--lemon);font-weight:900}.step-row h3{font-size:.91rem;color:#e8eee1;margin-bottom:3px}.step-row p{font-size:.76rem;color:#8c998a;line-height:1.8}.step-symbol{margin-right:auto;color:rgba(220,255,114,.65);font-size:1.2rem}
.faq-section{padding:100px 0 80px}.faq-section .section-heading{margin-bottom:28px}.faq-list{width:min(760px,100%);margin:auto;display:grid;gap:10px}.faq-item{border:1px solid rgba(255,255,255,.09);border-radius:17px;background:rgba(255,255,255,.035);padding:0 19px;transition:border-color .25s,background .25s}.faq-item[open]{border-color:rgba(220,255,114,.22);background:rgba(220,255,114,.035)}.faq-item summary{list-style:none;cursor:pointer;display:flex;justify-content:space-between;align-items:center;gap:14px;padding:17px 0;color:#e6ecdf;font-size:.87rem;font-weight:750}.faq-item summary::-webkit-details-marker{display:none}.faq-item summary span{color:var(--lemon);font-size:1.2rem;transition:transform .2s}.faq-item[open] summary span{transform:rotate(45deg)}.faq-item p{padding:0 0 17px;color:#97a493;font-size:.8rem;line-height:2}
.bottom-cta{position:relative;overflow:hidden;margin:10px 0 30px;padding:30px 34px;border-radius:25px;display:flex;align-items:center;gap:20px}.bottom-cta:after{content:"";position:absolute;width:230px;height:230px;border-radius:50%;left:-100px;top:-120px;background:rgba(220,255,114,.09);filter:blur(15px)}.cta-lemon{flex:0 0 63px;width:63px;height:63px;display:grid;place-items:center;border:1px solid rgba(220,255,114,.17);background:rgba(220,255,114,.09);border-radius:20px;font-size:2rem;animation:lemonFloat 4s ease-in-out infinite}.cta-copy{flex:1}.cta-copy h2{font-size:1.27rem;margin:5px 0;color:#eff5e7}.cta-copy p{color:#94a08f;font-size:.8rem}.bottom-cta>.btn{position:relative;z-index:2;white-space:nowrap}.landing-footer{display:flex;align-items:center;justify-content:space-between;gap:16px;color:#778476;font-size:.75rem;padding:6px 2px 12px}.footer-brand{font-size:.85rem}.footer-brand .brand-mark{width:31px;height:31px;font-size:1rem}.landing-footer>a:last-child{color:#aab7a3}.landing-footer>a:last-child:hover{color:var(--lemon)}
.reveal{opacity:0;transform:translateY(18px);transition:opacity .65s ease,transform .65s cubic-bezier(.2,.8,.2,1)}.reveal.is-visible{opacity:1;transform:translateY(0)}
.demo-toast{position:fixed;bottom:24px;left:50%;z-index:200;transform:translate(-50%,15px);opacity:0;pointer-events:none;padding:11px 17px;border-radius:13px;background:rgba(23,39,22,.95);border:1px solid rgba(220,255,114,.28);color:#eaffc1;font-size:.8rem;box-shadow:0 12px 36px #0008;transition:.25s}.demo-toast.show{opacity:1;transform:translate(-50%,0)}

/* Dialogs */
.modal-backdrop{position:fixed;inset:0;z-index:100;display:grid;place-items:center;padding:18px;background:rgba(3,8,5,.76);backdrop-filter:blur(0);opacity:0;visibility:hidden;transition:opacity .25s ease,visibility .25s ease,backdrop-filter .25s ease;overflow-y:auto}.modal-backdrop.is-open{opacity:1;visibility:visible;backdrop-filter:blur(12px)}.modal-card{position:relative;width:min(100%,510px);max-height:calc(100vh - 36px);overflow-y:auto;border-radius:27px;padding:30px;background:linear-gradient(145deg,rgba(28,40,29,.98),rgba(12,20,15,.98));border:1px solid rgba(255,255,255,.14);transform:translateY(22px) scale(.97);transition:transform .3s cubic-bezier(.2,.8,.2,1);box-shadow:0 35px 100px #0009}.is-open .modal-card{transform:translateY(0) scale(1)}.modal-close{position:absolute;left:18px;top:16px;width:36px;height:36px;border-radius:12px;border:1px solid rgba(255,255,255,.13);background:rgba(255,255,255,.06);color:#eaf0e5;font-size:1.5rem;cursor:pointer}.modal-close:hover{background:rgba(255,255,255,.13);transform:rotate(90deg)}.modal-kicker{color:var(--lemon);font-size:.8rem;font-weight:850}.modal-card h2{font-size:1.55rem;margin:8px 0 3px}.modal-subtitle{color:#9ba99d;font-size:.85rem;margin-bottom:19px}.modal-card label{display:block;color:#c6d0c4;font-size:.83rem;margin:14px 0 5px}.modal-card input,.modal-card select{width:100%;margin:0;background:rgba(3,10,8,.58);border:1px solid rgba(255,255,255,.12);border-radius:13px;min-height:48px;color:#f3f6ed;padding:11px 13px}.modal-card input:focus,.modal-card select:focus{border-color:rgba(220,255,114,.65);box-shadow:0 0 0 4px rgba(220,255,114,.09)}.optional{color:#7e8a80;font-weight:400;font-size:.72rem}.form-two{display:grid;grid-template-columns:1fr 1fr;gap:12px}.modal-submit{width:100%;margin-top:22px}.modal-switch{text-align:center;color:#94a096;font-size:.8rem;margin-top:19px}.modal-switch button{border:0;background:none;color:var(--lemon);font:inherit;font-weight:850;cursor:pointer}.modal-switch button:hover{text-decoration:underline}.modal-active{overflow:hidden}.login-modal{max-width:450px}

/* Consistent app pages */
.container{width:min(100% - 32px,980px);max-width:980px;padding:28px 0 56px}.container .header{padding:30px 0 23px}.container .card{background:linear-gradient(145deg,rgba(26,32,27,.94),rgba(15,21,17,.9));border:1px solid rgba(255,255,255,.09);border-radius:23px;box-shadow:0 18px 55px rgba(0,0,0,.24),inset 0 1px rgba(255,255,255,.035)}.container .logo{background:linear-gradient(120deg,#eaffb6,#c9f46d,#a8e9bd);-webkit-background-clip:text;background-clip:text}.container .btn{border-radius:15px}.container input,.container textarea,.container select{background:rgba(7,12,8,.72);border:1px solid rgba(255,255,255,.11);color:#f3f6ed}.container .btn-outline{background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.13);color:#edf2e8}.container .stats{grid-template-columns:repeat(2,minmax(0,190px));gap:12px}.container .stat{background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.09);border-radius:18px}.container .message-card{border-radius:18px;background:rgba(255,255,255,.035);border-color:rgba(255,255,255,.08)}
@media(max-width:1000px){.landing-shell{width:min(100% - 38px,900px)}.hero-section{min-height:610px;padding-inline:2%}.hero-copy h1{font-size:clamp(2.6rem,5.2vw,4.4rem)}.phone-device{transform:scale(.94);transform-origin:center}.feature-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.phone-stage{height:540px}}
@media(max-width:760px){.landing-shell{width:calc(100% - 28px);padding-top:12px}.topbar{top:8px;height:62px;padding:0 13px;border-radius:18px}.brand{font-size:.97rem}.brand-mark{width:35px;height:35px}.desktop-nav{display:none}.nav-login{font-size:.73rem;padding:9px 11px;gap:7px}.hero-section{grid-template-columns:1fr;gap:0;padding:53px 2px 28px;min-height:unset}.hero-copy{text-align:center}.hero-copy .eyebrow{font-size:.72rem}.hero-copy h1{font-size:clamp(2.6rem,10.7vw,4rem);letter-spacing:-1.7px;margin:20px 0 12px}.hero-description{margin:auto;font-size:.88rem;line-height:2}.hero-actions{justify-content:center;margin-top:22px}.hero-actions .btn{flex:1;min-width:145px;padding-inline:13px}.hero-proof{justify-content:center;font-size:.7rem;gap:9px}.hero-scroll{justify-content:center;margin-top:23px}.phone-stage{height:570px;margin-top:7px;overflow:hidden}.stage-ring.ring-a{width:400px;height:400px}.stage-ring.ring-b{width:330px;height:330px}.phone-device{transform:scale(.91)}.chip-top{right:0;top:55px}.chip-bottom{left:0;bottom:72px}.float-chip{padding:9px 10px}.float-chip b{font-size:9px}.float-chip small{font-size:7px}.demo-controls{bottom:0;width:min(370px,96%)}.trust-strip{gap:10px 13px;padding:15px 12px;font-size:.7rem}.trust-strip>span{width:100%;text-align:center}.features-section{padding:72px 0 55px}.feature-grid{gap:10px}.feature-card{padding:18px;min-height:218px}.feature-card h3{font-size:.9rem}.feature-card p{font-size:.73rem}.how-section{grid-template-columns:1fr;gap:27px;padding:28px 20px;border-radius:22px}.how-copy{text-align:center}.how-copy>p{margin-inline:auto}.how-copy .btn{width:100%}.steps-list{gap:9px}.step-row{padding:14px 13px;gap:11px}.faq-section{padding:70px 0 55px}.bottom-cta{padding:22px;flex-wrap:wrap;text-align:center;justify-content:center}.cta-lemon{margin:auto}.cta-copy{flex:1 1 100%}.bottom-cta>.btn{width:100%}.landing-footer{flex-wrap:wrap;justify-content:center;text-align:center}.landing-footer>span{order:3;flex-basis:100%}.container{width:calc(100% - 24px);padding-top:14px}.container .stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:430px){.hero-actions{flex-direction:column}.hero-actions .btn{width:100%}.phone-stage{height:535px}.phone-device{transform:scale(.84)}.chip-top{right:-6px}.chip-bottom{left:-7px}.float-chip{transform:scale(.91)}.demo-controls{width:100%}.demo-tab{font-size:8px}.feature-grid{grid-template-columns:1fr}.feature-card{min-height:unset}.feature-card p{max-width:330px}.form-two{grid-template-columns:1fr}.modal-card{padding:26px 19px}.trust-strip>i{display:none}.trust-strip b{width:42%;text-align:center}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;scroll-behavior:auto!important;transition-duration:.01ms!important}.reveal{opacity:1;transform:none}}
"""

BASE_STYLE += r"""

/* LEMON EXPERIENCE 3.0 — cohesive public, success, dashboard and modal themes */
:root{--theme-ease:cubic-bezier(.2,.8,.2,1)}

/* Ten distinct palettes. Legacy identifiers remain valid for existing records. */
:is(body,.modal-backdrop,.theme-live-preview).theme-wall{--theme-bg:#11151e;--theme-ink:#f7f4ed;--theme-muted:#b0a99c;--theme-accent:#ffb45f;--theme-accent-2:#f16f53;--theme-glow:rgba(255,164,79,.22);--theme-glow-2:rgba(128,144,177,.15);--theme-line:rgba(255,190,116,.19);--theme-card:rgba(31,35,45,.91);--theme-pattern:linear-gradient(135deg,transparent 47%,rgba(255,180,95,.06) 48%,rgba(255,180,95,.06) 50%,transparent 51%);--theme-pattern-size:32px 32px}
:is(body,.modal-backdrop,.theme-live-preview).theme-dumpster{--theme-bg:#170d0a;--theme-ink:#fff4e9;--theme-muted:#c6a38c;--theme-accent:#ff873c;--theme-accent-2:#e84b2d;--theme-glow:rgba(255,89,34,.25);--theme-glow-2:rgba(255,180,67,.13);--theme-line:rgba(255,132,64,.2);--theme-card:rgba(43,23,16,.92);--theme-pattern:radial-gradient(circle,rgba(255,147,65,.15) 1px,transparent 1.5px);--theme-pattern-size:24px 24px}
:is(body,.modal-backdrop,.theme-live-preview).theme-bag{--theme-bg:#0b101b;--theme-ink:#f5f5ff;--theme-muted:#a4b0ca;--theme-accent:#ff4f7c;--theme-accent-2:#7664ff;--theme-glow:rgba(255,57,115,.23);--theme-glow-2:rgba(91,105,255,.19);--theme-line:rgba(159,151,255,.19);--theme-card:rgba(21,27,48,.92);--theme-pattern:repeating-linear-gradient(135deg,transparent 0 24px,rgba(255,255,255,.035) 25px 26px);--theme-pattern-size:auto}
:is(body,.modal-backdrop,.theme-live-preview).theme-tree{--theme-bg:#091710;--theme-ink:#eff9ef;--theme-muted:#a0b9a6;--theme-accent:#8de0a0;--theme-accent-2:#3cab76;--theme-glow:rgba(67,183,112,.22);--theme-glow-2:rgba(184,212,104,.11);--theme-line:rgba(137,220,160,.17);--theme-card:rgba(16,43,29,.92);--theme-pattern:radial-gradient(ellipse at 50% 0%,rgba(110,205,130,.12),transparent 70%);--theme-pattern-size:auto}
:is(body,.modal-backdrop,.theme-live-preview).theme-aurora{--theme-bg:#0b1020;--theme-ink:#f0f7ff;--theme-muted:#a3b4cf;--theme-accent:#6ce5d1;--theme-accent-2:#a78bfa;--theme-glow:rgba(65,220,204,.2);--theme-glow-2:rgba(153,113,255,.2);--theme-line:rgba(108,229,209,.19);--theme-card:rgba(21,27,51,.92);--theme-pattern:linear-gradient(120deg,transparent 30%,rgba(112,238,213,.055),transparent 70%);--theme-pattern-size:100% 100%}
:is(body,.modal-backdrop,.theme-live-preview).theme-ocean{--theme-bg:#071522;--theme-ink:#eff9ff;--theme-muted:#9bb9ce;--theme-accent:#65caff;--theme-accent-2:#3b92df;--theme-glow:rgba(48,167,230,.23);--theme-glow-2:rgba(58,111,190,.16);--theme-line:rgba(101,202,255,.2);--theme-card:rgba(12,37,57,.93);--theme-pattern:repeating-radial-gradient(ellipse at 100% 0%,transparent 0 23px,rgba(101,202,255,.045) 24px 25px);--theme-pattern-size:auto}
:is(body,.modal-backdrop,.theme-live-preview).theme-sunset{--theme-bg:#1a1015;--theme-ink:#fff3ed;--theme-muted:#c8a9a0;--theme-accent:#ffb16a;--theme-accent-2:#f06b89;--theme-glow:rgba(255,135,91,.22);--theme-glow-2:rgba(190,84,119,.15);--theme-line:rgba(255,177,106,.18);--theme-card:rgba(48,27,31,.93);--theme-pattern:linear-gradient(0deg,rgba(255,133,94,.045) 1px,transparent 1px);--theme-pattern-size:100% 22px}
:is(body,.modal-backdrop,.theme-live-preview).theme-lavender{--theme-bg:#120e1d;--theme-ink:#f7f1ff;--theme-muted:#b8a9cc;--theme-accent:#c2a0ff;--theme-accent-2:#8b74ed;--theme-glow:rgba(174,123,255,.23);--theme-glow-2:rgba(111,91,220,.15);--theme-line:rgba(194,160,255,.2);--theme-card:rgba(36,27,54,.93);--theme-pattern:radial-gradient(circle,rgba(194,160,255,.16) 1px,transparent 1.7px);--theme-pattern-size:28px 28px}
:is(body,.modal-backdrop,.theme-live-preview).theme-rose{--theme-bg:#1a0d17;--theme-ink:#fff1f7;--theme-muted:#c9a4b6;--theme-accent:#ff88b8;--theme-accent-2:#df5c9e;--theme-glow:rgba(255,103,169,.22);--theme-glow-2:rgba(194,79,142,.15);--theme-line:rgba(255,136,184,.2);--theme-card:rgba(48,22,42,.93);--theme-pattern:linear-gradient(45deg,transparent 48%,rgba(255,136,184,.045) 49%,rgba(255,136,184,.045) 51%,transparent 52%);--theme-pattern-size:36px 36px}
:is(body,.modal-backdrop,.theme-live-preview).theme-noir{--theme-bg:#101114;--theme-ink:#f3f3f4;--theme-muted:#a4a5aa;--theme-accent:#d2d4dc;--theme-accent-2:#8e929d;--theme-glow:rgba(194,199,212,.15);--theme-glow-2:rgba(100,105,117,.12);--theme-line:rgba(220,223,232,.14);--theme-card:rgba(34,36,42,.94);--theme-pattern:linear-gradient(0deg,transparent 95%,rgba(255,255,255,.035) 96%),linear-gradient(90deg,transparent 95%,rgba(255,255,255,.025) 96%);--theme-pattern-size:42px 42px}

/* Shared app shell: all non-home pages feel like one polished application. */
body.themed-app{background:radial-gradient(ellipse at 8% 0%,var(--theme-glow),transparent 39rem),radial-gradient(ellipse at 93% 75%,var(--theme-glow-2),transparent 34rem),var(--theme-bg);background-attachment:fixed}
body.themed-app:after{content:"";position:fixed;z-index:-1;pointer-events:none;inset:0;opacity:.34;background-image:var(--theme-pattern);background-size:var(--theme-pattern-size,auto);mask-image:linear-gradient(to bottom,black,transparent 88%)}
.app-page{animation:appPageIn .72s var(--theme-ease) both}
@keyframes appPageIn{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:translateY(0)}}
.app-topbar{border-color:var(--theme-line);background:linear-gradient(120deg,color-mix(in srgb,var(--theme-card) 82%,transparent),rgba(7,12,18,.57));box-shadow:0 16px 42px rgba(0,0,0,.18),inset 0 1px rgba(255,255,255,.05);transition:border-color .35s,background .35s}
.app-brand-mark{color:var(--theme-accent);box-shadow:0 0 25px color-mix(in srgb,var(--theme-accent) 13%,transparent)}
.theme-chip,.status-chip{border-color:var(--theme-line);color:var(--theme-muted)}
.app-hero{background:linear-gradient(118deg,color-mix(in srgb,var(--theme-card) 95%,var(--theme-accent) 8%),color-mix(in srgb,var(--theme-bg) 82%,#080b10));border-color:var(--theme-line);box-shadow:0 24px 65px rgba(0,0,0,.22),inset 0 1px rgba(255,255,255,.055);animation:heroReveal .75s .08s var(--theme-ease) both}
@keyframes heroReveal{from{opacity:0;transform:translateY(10px) scale(.99)}to{opacity:1;transform:translateY(0) scale(1)}}
.app-hero h1{color:var(--theme-ink)}
.app-hero p,.side-panel p{color:var(--theme-muted)}
.app-avatar{color:var(--theme-accent);box-shadow:0 12px 34px color-mix(in srgb,var(--theme-accent) 10%,transparent)}
body.themed-app .card,body.themed-app .side-panel{border-color:var(--theme-line);background:linear-gradient(145deg,color-mix(in srgb,var(--theme-card) 90%,transparent),color-mix(in srgb,var(--theme-bg) 90%,#07090d));box-shadow:0 18px 55px rgba(0,0,0,.19),inset 0 1px rgba(255,255,255,.045);transition:transform .28s var(--theme-ease),border-color .28s,box-shadow .28s}
body.themed-app .card:hover,body.themed-app .side-panel:hover{border-color:color-mix(in srgb,var(--theme-accent) 33%,var(--theme-line));box-shadow:0 22px 60px rgba(0,0,0,.23),0 0 28px color-mix(in srgb,var(--theme-accent) 5%,transparent)}
body.themed-app .btn:not(.btn-outline){background:linear-gradient(120deg,var(--theme-accent),var(--theme-accent-2));color:#101014;border:1px solid color-mix(in srgb,var(--theme-accent) 62%,white);box-shadow:0 10px 28px color-mix(in srgb,var(--theme-accent) 19%,transparent),inset 0 1px rgba(255,255,255,.25)}
body.themed-app .btn-outline{background:rgba(255,255,255,.045);border-color:var(--theme-line);color:var(--theme-ink);box-shadow:inset 0 1px rgba(255,255,255,.045)}
body.themed-app .btn-outline:hover{background:color-mix(in srgb,var(--theme-accent) 11%,rgba(255,255,255,.05));border-color:var(--theme-accent)}
body.themed-app label{color:var(--theme-muted)}
body.themed-app input,body.themed-app textarea,body.themed-app select{background:rgba(3,8,14,.48);border-color:var(--theme-line);color:var(--theme-ink)}
body.themed-app input:focus,body.themed-app textarea:focus,body.themed-app select:focus{border-color:var(--theme-accent);box-shadow:0 0 0 4px color-mix(in srgb,var(--theme-accent) 15%,transparent)}
body.themed-app .stat{border-color:var(--theme-line);background:linear-gradient(145deg,rgba(255,255,255,.075),rgba(255,255,255,.02));animation:statPop .55s var(--theme-ease) both}
body.themed-app .stat:nth-child(2){animation-delay:.08s}body.themed-app .stat strong{color:var(--theme-accent)}
@keyframes statPop{from{opacity:0;transform:translateY(12px) scale(.98)}to{opacity:1;transform:translateY(0) scale(1)}}
body.themed-app .message-card{border-color:var(--theme-line);border-right-color:var(--theme-accent);background:linear-gradient(145deg,color-mix(in srgb,var(--theme-card) 89%,white 3%),rgba(5,9,14,.46));transition:transform .23s,border-color .23s,box-shadow .23s}
body.themed-app .message-card:hover{transform:translateY(-3px);box-shadow:0 15px 35px rgba(0,0,0,.2)}
body.themed-app .message-card.pinned{border-right-color:var(--theme-accent-2)}
body.themed-app .filter-btn.active,body.themed-app .sticker-btn.selected{background:color-mix(in srgb,var(--theme-accent) 15%,transparent);border-color:var(--theme-accent);color:var(--theme-ink)}
body.themed-app .sticker-btn{transition:transform .2s,background .2s,border-color .2s}body.themed-app .sticker-btn:hover{transform:translateY(-3px) scale(1.04)}
body.themed-app .share-box{border-color:var(--theme-line);background:rgba(2,6,10,.42)}
body.themed-app .side-feature{border-color:var(--theme-line)}body.themed-app .side-icon{background:color-mix(in srgb,var(--theme-accent) 13%,transparent)}

/* Public send page refinements */
.public-grid{grid-template-columns:minmax(0,1.28fr) minmax(260px,.72fr);gap:19px}
.send-card{position:relative;overflow:hidden}
.send-card:before{content:"";position:absolute;inset:0 0 auto;height:2px;background:linear-gradient(90deg,transparent,var(--theme-accent),var(--theme-accent-2),transparent);opacity:.8}
.send-card-head{padding-bottom:15px;border-bottom:1px solid var(--theme-line)}
.send-card-head h2{font-size:1.15rem;color:var(--theme-ink)}
.send-card-head span{padding:6px 10px;border-radius:999px;border:1px solid var(--theme-line);background:color-mix(in srgb,var(--theme-accent) 9%,transparent);color:var(--theme-muted)}
body.themed-app .public-grid .card,body.themed-app .side-panel{animation:cardRise .62s var(--theme-ease) both}
body.themed-app .public-grid .side-panel{animation-delay:.1s}
@keyframes cardRise{from{opacity:0;transform:translateY(17px)}to{opacity:1;transform:translateY(0)}}
.side-panel{position:relative;overflow:hidden}
.side-panel:after{content:"";position:absolute;left:-65px;top:-75px;width:160px;height:160px;border-radius:50%;background:var(--theme-glow);filter:blur(24px);pointer-events:none}
.side-panel h3{position:relative;z-index:1;color:var(--theme-ink)}
body.themed-app .char-row{color:var(--theme-muted)}
body.themed-app .flash{border-color:var(--theme-line);backdrop-filter:blur(18px)}
body.themed-app .flash.success{color:var(--theme-ink);background:color-mix(in srgb,var(--theme-accent) 12%,transparent)}
body.themed-app .flash.error{color:#ffd0d4;background:rgba(210,55,78,.12)}

/* Dashboard details */
.dashboard-hero{min-height:185px}
.dashboard-hero .app-hero-copy{padding:3px 0}
.dashboard-quick-actions .btn{backdrop-filter:blur(14px)}
.dashboard-link-card{position:relative;overflow:hidden}
.dashboard-link-card:before{content:"";position:absolute;inset:0 0 auto;height:2px;background:linear-gradient(90deg,transparent,var(--theme-accent),transparent)}
.dashboard-section-title h2{color:var(--theme-ink)}
.dashboard-section-title p{color:var(--theme-muted)}
.dashboard-toolbar .btn,.dashboard-link-actions .btn{transition:transform .22s var(--theme-ease),border-color .22s,background .22s}
.dashboard-toolbar .btn:hover,.dashboard-link-actions .btn:hover{transform:translateY(-2px)}

/* Link-delivery page */
.success-page{max-width:1050px}
.success-hero{margin-bottom:19px;min-height:176px}
.success-avatar{font-size:2.25rem}
.success-seal{position:relative;z-index:1;flex:0 0 54px;width:54px;height:54px;border-radius:18px;display:grid;place-items:center;background:color-mix(in srgb,var(--theme-accent) 16%,transparent);border:1px solid var(--theme-line);color:var(--theme-accent);font-size:1.65rem;font-weight:900;box-shadow:0 0 30px color-mix(in srgb,var(--theme-accent) 13%,transparent)}
.success-layout{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(260px,.75fr);gap:17px;align-items:start}
.success-main-card{padding:clamp(22px,3.2vw,34px)!important}
.success-card-heading{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px}
.success-card-heading h2{font-size:1.22rem;margin-top:5px;color:var(--theme-ink)}
.success-share-box{padding:9px;gap:9px}.success-share-box input{direction:ltr;text-align:left;font-size:.86rem}
.success-share-box .btn{white-space:nowrap}
.success-code-row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:16px 17px;margin-top:18px;border-radius:17px;border:1px solid var(--theme-line);background:color-mix(in srgb,var(--theme-accent) 7%,rgba(255,255,255,.025))}
.success-code-row span,.success-code-row small{display:block;color:var(--theme-muted);font-size:.79rem}.success-code-row small{font-size:.68rem;margin-top:4px}
.success-code-row strong{direction:ltr;letter-spacing:3px;color:var(--theme-accent);font-size:1.42rem}
.success-security-note{display:flex;align-items:flex-start;gap:10px;margin:14px 0 18px;padding:13px 14px;border-radius:14px;background:rgba(255,255,255,.035);border:1px solid var(--theme-line)}
.success-security-note>span{font-size:1.15rem}.success-security-note p{font-size:.73rem;line-height:1.9;color:var(--theme-muted)}
.success-actions{display:grid;grid-template-columns:1fr 1fr;gap:9px}.success-share-shortcuts{display:flex;gap:18px;justify-content:center;margin-top:17px;font-size:.75rem}.success-share-shortcuts a{color:var(--theme-muted);transition:color .2s}.success-share-shortcuts a:hover{color:var(--theme-accent)}
.success-next-panel{padding:23px!important}.success-next-icon{width:48px;height:48px;display:grid;place-items:center;border-radius:15px;background:color-mix(in srgb,var(--theme-accent) 13%,transparent);font-size:1.45rem;margin-bottom:15px}
.success-next-panel h3{font-size:1.05rem;margin-bottom:6px}.success-next-panel>p{font-size:.76rem;line-height:1.9;margin-bottom:17px}
.success-step{display:flex;align-items:flex-start;gap:11px;padding:13px 0;border-top:1px solid var(--theme-line)}.success-step>span{flex:0 0 27px;width:27px;height:27px;border-radius:9px;display:grid;place-items:center;background:color-mix(in srgb,var(--theme-accent) 15%,transparent);color:var(--theme-accent);font-size:.76rem;font-weight:900}.success-step b,.success-step small{display:block}.success-step b{font-size:.78rem;color:var(--theme-ink)}.success-step small{font-size:.68rem;color:var(--theme-muted);line-height:1.8;margin-top:3px}
.success-theme-note{margin-top:12px;padding:11px;border-radius:13px;background:color-mix(in srgb,var(--theme-accent) 8%,transparent);color:var(--theme-muted);font-size:.69rem;line-height:1.8}.success-theme-note i{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--theme-accent);box-shadow:0 0 12px var(--theme-accent);margin-left:6px}
.success-page>.footer{color:var(--theme-muted);text-align:center;padding-top:26px}.success-page>.footer span{opacity:.55;margin:0 5px}

/* Live theme selector in creation popup */
.modal-backdrop{--theme-bg:#11151e;--theme-ink:#f7f4ed;--theme-muted:#b0a99c;--theme-accent:#ffb45f;--theme-accent-2:#f16f53;--theme-glow:rgba(255,164,79,.22);--theme-glow-2:rgba(128,144,177,.15);--theme-line:rgba(255,190,116,.19);--theme-card:rgba(31,35,45,.96);background:radial-gradient(ellipse at 15% 10%,var(--theme-glow),transparent 34rem),radial-gradient(ellipse at 90% 88%,var(--theme-glow-2),transparent 30rem),rgba(3,6,10,.78)}
.modal-card{width:min(100%,600px);padding:clamp(22px,3vw,32px);background:linear-gradient(145deg,color-mix(in srgb,var(--theme-card) 96%,white 2%),color-mix(in srgb,var(--theme-bg) 91%,#05070a));border-color:var(--theme-line);box-shadow:0 36px 110px rgba(0,0,0,.62),inset 0 1px rgba(255,255,255,.075);transition:transform .32s var(--theme-ease),background .42s,border-color .42s,box-shadow .42s}
.modal-card:before{content:"";position:absolute;left:-95px;top:-125px;width:280px;height:280px;border-radius:50%;background:var(--theme-glow);filter:blur(28px);pointer-events:none;transition:background .4s}
.modal-card>*{position:relative;z-index:1}.modal-card h2{color:var(--theme-ink)}.modal-card .modal-kicker{color:var(--theme-accent)}.modal-card .modal-subtitle,.modal-card .modal-switch{color:var(--theme-muted)}
.modal-card label{color:var(--theme-muted)}.modal-card input,.modal-card select{color:var(--theme-ink);background:rgba(0,0,0,.27);border-color:var(--theme-line)}
.modal-card input:focus,.modal-card select:focus{border-color:var(--theme-accent);box-shadow:0 0 0 4px color-mix(in srgb,var(--theme-accent) 14%,transparent)}
.modal-card .btn-primary-glass,.modal-card .modal-submit{background:linear-gradient(120deg,var(--theme-accent),var(--theme-accent-2));color:#141318;border:1px solid color-mix(in srgb,var(--theme-accent) 60%,white);box-shadow:0 11px 32px color-mix(in srgb,var(--theme-accent) 23%,transparent),inset 0 1px rgba(255,255,255,.24)}
.modal-card .modal-switch button{color:var(--theme-accent)}.modal-close{color:var(--theme-ink);border-color:var(--theme-line);background:rgba(255,255,255,.055);transition:transform .25s,background .25s}
.theme-current-note{min-width:0}.selected-theme-readout{display:flex;align-items:center;gap:9px;min-height:48px;padding:8px 12px;margin-top:8px;border-radius:13px;border:1px solid var(--theme-line);background:rgba(255,255,255,.035);color:var(--theme-ink)}.selected-theme-readout span{font-size:1.25rem}.selected-theme-readout b{font-size:.8rem}
.theme-picker-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px;margin-top:14px}
.theme-picker-option{position:relative;overflow:hidden;display:flex;flex-direction:column;align-items:flex-start;justify-content:center;gap:5px;min-width:0;min-height:79px;padding:10px 9px;border-radius:14px;border:1px solid var(--theme-line);background:rgba(255,255,255,.035);color:var(--theme-muted);font-family:inherit;text-align:right;cursor:pointer;transition:transform .22s var(--theme-ease),background .22s,border-color .22s,color .22s,box-shadow .22s}
.theme-picker-option:hover{transform:translateY(-3px);color:var(--theme-ink);border-color:color-mix(in srgb,var(--theme-accent) 45%,var(--theme-line));background:rgba(255,255,255,.065)}
.theme-option-icon{font-size:1.2rem;filter:drop-shadow(0 3px 8px color-mix(in srgb,var(--theme-accent) 25%,transparent))}.theme-option-name{font-size:.68rem;font-weight:800;line-height:1.5}.theme-option-check{position:absolute;top:6px;left:7px;width:17px;height:17px;display:grid;place-items:center;border-radius:50%;font-size:.62rem;background:var(--theme-accent);color:#141318;opacity:0;transform:scale(.65);transition:.2s}
.theme-picker-option.selected{border-color:var(--theme-accent);background:color-mix(in srgb,var(--theme-accent) 12%,rgba(255,255,255,.035));color:var(--theme-ink);box-shadow:0 0 0 2px color-mix(in srgb,var(--theme-accent) 12%,transparent),0 10px 25px rgba(0,0,0,.14)} .theme-picker-option.selected .theme-option-check{opacity:1;transform:scale(1)}
.theme-picker-option:after{content:"";position:absolute;left:0;top:0;width:100%;height:3px;background:linear-gradient(90deg,var(--swatch-a,#fff),var(--swatch-b,#aaa));opacity:.8}
.theme-picker-option[data-theme-choice="wall"]{--swatch-a:#ffb45f;--swatch-b:#f16f53}
.theme-picker-option[data-theme-choice="dumpster"]{--swatch-a:#ff873c;--swatch-b:#e84b2d}
.theme-picker-option[data-theme-choice="bag"]{--swatch-a:#ff4f7c;--swatch-b:#7664ff}
.theme-picker-option[data-theme-choice="tree"]{--swatch-a:#8de0a0;--swatch-b:#3cab76}
.theme-picker-option[data-theme-choice="aurora"]{--swatch-a:#6ce5d1;--swatch-b:#a78bfa}
.theme-picker-option[data-theme-choice="ocean"]{--swatch-a:#65caff;--swatch-b:#3b92df}
.theme-picker-option[data-theme-choice="sunset"]{--swatch-a:#ffb16a;--swatch-b:#f06b89}
.theme-picker-option[data-theme-choice="lavender"]{--swatch-a:#c2a0ff;--swatch-b:#8b74ed}
.theme-picker-option[data-theme-choice="rose"]{--swatch-a:#ff88b8;--swatch-b:#df5c9e}
.theme-picker-option[data-theme-choice="noir"]{--swatch-a:#d2d4dc;--swatch-b:#8e929d}
.theme-live-preview{position:relative;overflow:hidden;margin-top:13px;padding:14px;border:1px solid var(--theme-line);border-radius:17px;background:radial-gradient(circle at 0% 0%,var(--theme-glow),transparent 60%),linear-gradient(135deg,color-mix(in srgb,var(--theme-card) 90%,var(--theme-accent) 5%),color-mix(in srgb,var(--theme-bg) 93%,#05070a));transition:background .4s,border-color .4s,box-shadow .4s;box-shadow:inset 0 1px rgba(255,255,255,.06)}
.theme-live-preview:after{content:"";position:absolute;inset:0;pointer-events:none;opacity:.28;background-image:var(--theme-pattern);background-size:var(--theme-pattern-size,auto)}
.theme-preview-top,.theme-preview-profile,.theme-preview-message,.theme-preview-footer{position:relative;z-index:1}.theme-preview-top{display:flex;align-items:center;gap:8px;color:var(--theme-ink);font-size:.76rem}.theme-preview-dot{width:8px;height:8px;border-radius:50%;background:var(--theme-accent);box-shadow:0 0 14px var(--theme-accent)}.theme-preview-label{margin-right:auto;color:var(--theme-muted);font-size:.65rem}
.theme-preview-profile{display:flex;align-items:center;gap:10px;margin-top:12px;padding:10px;border-radius:13px;background:rgba(255,255,255,.055);border:1px solid var(--theme-line)}.theme-preview-avatar{width:35px;height:35px;display:grid;place-items:center;border-radius:11px;background:color-mix(in srgb,var(--theme-accent) 16%,transparent);font-size:1.15rem}.theme-preview-profile b,.theme-preview-profile small{display:block}.theme-preview-profile b{font-size:.72rem;color:var(--theme-ink)}.theme-preview-profile small{font-size:.62rem;color:var(--theme-muted);margin-top:2px}.theme-preview-profile i{font-size:.59rem;font-style:normal;color:var(--theme-accent);margin-right:auto}
.theme-preview-message{margin-top:8px;padding:10px 12px;border-radius:12px;background:color-mix(in srgb,var(--theme-accent) 9%,rgba(255,255,255,.035));border:1px solid var(--theme-line)}.theme-preview-message b{font-size:.68rem;color:var(--theme-accent)}.theme-preview-message p{font-size:.69rem;color:var(--theme-ink);margin-top:5px}
.theme-preview-footer{display:flex;justify-content:space-between;align-items:center;margin-top:9px;color:var(--theme-muted);font-size:.62rem}.theme-preview-footer b{padding:6px 11px;border-radius:9px;background:linear-gradient(120deg,var(--theme-accent),var(--theme-accent-2));color:#141318;font-size:.63rem}
.modal-card .theme-picker-grid+.theme-live-preview{margin-top:12px}

/* Settings live preview follows all new palettes too. */
.theme-live-preview .theme-preview-top,.theme-live-preview .theme-preview-message{color:var(--theme-ink)}
.settings-page .theme-live-preview{margin-top:14px}

@media(max-width:760px){.public-grid,.success-layout{grid-template-columns:1fr}.app-page{width:calc(100% - 24px);padding-top:12px}.success-hero{padding:19px;min-height:unset}.success-seal{display:none}.success-next-panel{order:2}.public-grid{gap:12px}.send-card{padding:19px!important}.side-panel{padding:19px}}
@media(max-width:520px){.success-card-heading{align-items:flex-start;flex-direction:column}.success-share-box{align-items:stretch;flex-direction:column}.success-share-box .btn{width:100%}.success-code-row{padding:13px}.success-code-row strong{font-size:1.2rem}.success-actions{grid-template-columns:1fr}.success-share-shortcuts{gap:13px}.theme-picker-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.theme-picker-option{min-height:67px;flex-direction:row;align-items:center}.theme-option-name{font-size:.7rem}.selected-theme-readout{min-height:44px}.form-two{grid-template-columns:1fr 1fr}.modal-card{max-height:calc(100dvh - 20px);padding:23px 17px}.modal-backdrop{padding:10px}}
@media(max-width:390px){.theme-picker-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.form-two{grid-template-columns:1fr}.success-share-shortcuts{flex-direction:column;align-items:center;gap:9px}}
@media(prefers-reduced-motion:reduce){.app-page,.app-hero,body.themed-app .stat,body.themed-app .public-grid .card,body.themed-app .public-grid .side-panel{animation:none!important}.theme-picker-option,.theme-live-preview,.modal-card{transition:none!important}}

"""


# ---------------------------------------------------------------------------
# Responsive hardening — preserve the user's edited UI while preventing
# horizontal overflow and grid/phone layout breakage across viewport sizes.
# ---------------------------------------------------------------------------
BASE_STYLE += r"""
/* Clip decorative glows at the viewport. `hidden` is a fallback for older engines. */
html, body {
    width: 100%;
    max-width: 100%;
    overflow-x: hidden !important;
    overflow-x: clip !important;
}
body.landing-page {
    position: relative;
    width: 100%;
    max-width: 100%;
    min-width: 0;
    overflow-x: hidden !important;
    overflow-x: clip !important;
}
.landing-page .ambient-a { left: 28px; }
.landing-page .ambient-b { right: 28px; }
.landing-page .landing-shell {
    width: min(1220px, calc(100% - 64px));
    max-width: 100%;
    margin-left: auto;
    margin-right: auto;
}
.landing-page main,
.landing-page section,
.landing-page .hero-section,
.landing-page .hero-copy,
.landing-page .phone-stage,
.landing-page .topbar,
.app-page,
.app-page *,
.app-page .container,
.app-page .card,
.public-grid,
.success-layout {
    min-width: 0;
}
.landing-page .hero-section {
    grid-template-columns: minmax(0, 1.04fr) minmax(0, .96fr);
}
.landing-page .topbar {
    width: 100%;
    max-width: 100%;
}
.landing-page .phone-stage { max-width: 100%; }
.app-page { width: min(100% - 36px, 1050px); max-width: 1050px; margin-left: auto; margin-right: auto; }
.app-page .container { width: 100%; max-width: 100%; }
.share-box, .success-share-box { min-width: 0; max-width: 100%; }
.share-box input, .success-share-box input { min-width: 0; max-width: 100%; }
img, video, iframe { max-width: 100%; }
/* Avoid the old scale-in message animation briefly widening the dashboard. */
@keyframes messageSlideIn {
    from { opacity: 0; transform: translateY(10px); }
    to { opacity: 1; transform: translateY(0); }
}
body.themed-app .message-card {
    animation: messageSlideIn .44s var(--theme-ease) both;
    min-width: 0;
    max-width: 100%;
}
body.themed-app .message-card div {
    min-width: 0;
    max-width: 100%;
    overflow-wrap: anywhere;
    word-break: break-word;
}
body.themed-app .app-hero-copy,
body.themed-app .app-hero h1,
body.themed-app .app-hero p { min-width: 0; overflow-wrap: anywhere; }

@media (max-width: 1120px) and (min-width: 761px) {
    .landing-page .landing-shell { width: min(100% - 38px, 900px); }
    .landing-page .hero-section {
        grid-template-columns: minmax(0, 1fr) minmax(0, .92fr);
        gap: 14px;
        padding-inline: 2.5%;
    }
    .landing-page .hero-copy h1 {
        font-size: clamp(2.35rem, 4.6vw, 3.7rem);
        letter-spacing: -1.4px;
        overflow-wrap: anywhere;
    }
    .landing-page .hero-description { font-size: .92rem; }
    .landing-page .phone-device { transform: scale(.9); }
    .landing-page .stage-glow { width: min(390px, 94%); height: min(390px, 94%); }
    .landing-page .stage-ring.ring-a { width: min(470px, 96%); height: min(470px, 96%); }
    .landing-page .stage-ring.ring-b { width: min(390px, 86%); height: min(390px, 86%); }
    .landing-page .desktop-nav { gap: clamp(12px, 2.4vw, 27px); }
    .landing-page .topbar { gap: 12px; padding-inline: 15px; }
}

@media (max-width: 760px) {
    .landing-page .landing-shell { width: calc(100% - 28px); }
    /* Keep background glows inside the narrow RTL viewport. */
    .landing-page .ambient-a { left: 14px; width: min(280px, 72vw); height: min(280px, 72vw); }
    .landing-page .ambient-b { left: auto; right: 14px; width: min(340px, 72vw); height: min(340px, 72vw); }
    .landing-page .ambient-c { left: auto; right: 14px; width: min(230px, 65vw); height: min(230px, 65vw); }
    .landing-page .hero-section { grid-template-columns: minmax(0, 1fr); }
    .landing-page .hero-copy,
    .landing-page .phone-stage { width: 100%; }
    .app-page { width: calc(100% - 24px); }
    .app-page .app-hero,
    .app-page .app-topbar,
    .app-page .public-grid,
    .app-page .success-layout { max-width: 100%; }
}

@media (max-width: 430px) {
    .landing-page .landing-shell { width: calc(100% - 22px); }
    .landing-page .topbar { gap: 8px; }
    .landing-page .brand { min-width: 0; }
    .landing-page .nav-login { flex-shrink: 0; }
    .landing-page .hero-copy h1 { overflow-wrap: anywhere; }
    .landing-page .hero-actions .btn { min-width: 0; }
    .app-page .app-hero { flex-wrap: wrap; }
    .app-page .app-hero-copy { min-width: 0; overflow-wrap: anywhere; }
    .app-page .share-box { flex-wrap: wrap; }
    .app-page .share-box input { flex: 1 1 100%; }
}

@media (max-width: 360px) {
    .landing-page .landing-shell { width: calc(100% - 18px); }
    .landing-page .topbar { padding-inline: 9px; }
    .landing-page .brand { gap: 6px; font-size: .82rem; }
    .landing-page .brand-mark { width: 31px; height: 31px; }
    .landing-page .nav-login { gap: 6px; padding: 8px 9px; font-size: .68rem; }
    .landing-page .hero-copy h1 { font-size: clamp(2.15rem, 10vw, 2.6rem); }
    .landing-page .phone-stage { transform: scale(.96); transform-origin: top center; margin-bottom: -18px; }
    .app-page { width: calc(100% - 18px); }
}

@media (prefers-reduced-motion: reduce) {
    .landing-page .ambient,
    .landing-page .phone-device,
    .landing-page .stage-ring,
    .landing-page .float-chip,
    .landing-page .phone-stage,
    .landing-page .hero-copy,
    .app-page,
    .app-page .app-hero,
    .app-page .stat { animation: none !important; }
}
"""


BASE_STYLE += r"""
/* Telegram contact links — shared polished glass treatment */
.telegram-link {
    display: inline-flex;
    flex: 0 0 auto;
    align-items: center;
    justify-content: center;
    gap: 8px;
    min-height: 42px;
    padding: 9px 13px;
    border-radius: 14px;
    color: #eaf7ff;
    text-decoration: none;
    font-size: .78rem;
    font-weight: 800;
    white-space: nowrap;
    background: linear-gradient(135deg, rgba(42,161,221,.20), rgba(24,115,190,.10));
    border: 1px solid rgba(91,190,239,.30);
    box-shadow: 0 8px 24px rgba(27,139,202,.10), inset 0 1px rgba(255,255,255,.08);
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    transition: transform .22s ease, background .22s ease, border-color .22s ease, box-shadow .22s ease;
}
.telegram-link:hover {
    color: #fff;
    transform: translateY(-2px);
    background: linear-gradient(135deg, rgba(42,161,221,.32), rgba(24,115,190,.19));
    border-color: rgba(111,207,249,.52);
    box-shadow: 0 12px 30px rgba(27,139,202,.20), inset 0 1px rgba(255,255,255,.12);
}
.telegram-link:active { transform: translateY(0) scale(.97); }
.telegram-icon { width: 19px; height: 19px; display: block; flex: 0 0 19px; fill: currentColor; }
.telegram-contact-group { display: inline-flex; flex: 0 0 auto; align-items: center; justify-content: center; gap: 8px; min-width: 0; }
.telegram-contact-group .telegram-link { min-width: 0; }
.telegram-link-secondary { background: linear-gradient(135deg, rgba(52,168,226,.13), rgba(96,117,220,.10)); border-color: rgba(126,163,244,.30); }
.telegram-link-secondary:hover { border-color: rgba(153,184,255,.52); }
.landing-page .telegram-link { min-height: 42px; }
.app-page .app-topbar { flex-wrap: wrap; }
.app-page .app-telegram-contact-group { margin-inline-start: auto; }
.app-page .app-telegram-link { margin-inline-start: 0; }
@media (max-width: 900px) and (min-width: 761px) {
    .landing-page .telegram-label { display: none; }
    .landing-page .telegram-link { width: 40px; height: 40px; min-height: 40px; padding: 0; border-radius: 13px; }
}
@media (max-width: 760px) {
    .telegram-contact-group { gap: 6px; }
}
@media (max-width: 760px) {
    .landing-page .telegram-link { width: 40px; height: 40px; min-height: 40px; padding: 0; border-radius: 13px; }
    .landing-page .telegram-label { display: none; }
    .app-page .app-telegram-link { min-height: 37px; width: 37px; height: 37px; padding: 8px; }
    .app-page .app-telegram-link .telegram-label { display: none; }
    .app-page .app-telegram-contact-group { margin-inline-start: 0; }
}
@media (max-width: 430px) {
    .app-page .app-topbar { gap: 8px; }
    .app-page .app-brand { min-width: 0; }
    .app-page .theme-chip { max-width: 42%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .app-page .app-telegram-link { margin-inline-start: 0; }
}
@media (prefers-reduced-motion: reduce) {
    .telegram-link { transition: none !important; }
}

"""

BASE_STYLE += r"""
/* Private Admin Panel — lemon glass control center */
body.admin-page{min-height:100vh;overflow-x:hidden;background:radial-gradient(ellipse at 12% 0%,rgba(220,255,114,.13),transparent 34rem),radial-gradient(ellipse at 92% 78%,rgba(53,172,130,.11),transparent 34rem),#090d0b;color:#f3f7ed}
.admin-shell{width:min(100% - 30px,900px);margin:0 auto;padding:24px 0 55px;position:relative;z-index:1}
.admin-shell.admin-wide{width:min(100% - 34px,1120px)}
.admin-topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 15px;border:1px solid rgba(255,255,255,.11);border-radius:20px;background:rgba(20,28,20,.64);backdrop-filter:blur(22px);box-shadow:0 14px 42px rgba(0,0,0,.2)}
.admin-topbar form{margin:0}.admin-brand{display:inline-flex;align-items:center;gap:9px;color:#f2f8e8;text-decoration:none;font-weight:850}.admin-brand>span{display:grid;place-items:center;width:36px;height:36px;border-radius:13px;background:rgba(220,255,114,.12);border:1px solid rgba(220,255,114,.18);font-size:1.2rem}.admin-brand small{font-size:.7rem;color:#9aa990;font-weight:600;margin-right:5px}
.admin-secure-pill{display:inline-flex;align-items:center;gap:7px;padding:8px 12px;border-radius:999px;border:1px solid rgba(220,255,114,.17);background:rgba(220,255,114,.07);font-size:.72rem;color:#dfff9b;white-space:nowrap}
.admin-auth-card{width:min(100%,470px);margin:clamp(36px,8vh,90px) auto 0;padding:clamp(22px,5vw,38px);border:1px solid rgba(255,255,255,.12);border-radius:28px;background:linear-gradient(145deg,rgba(27,39,28,.94),rgba(13,20,15,.95));box-shadow:0 28px 85px rgba(0,0,0,.42),inset 0 1px rgba(255,255,255,.05);text-align:center;animation:lemonRise .55s ease both}
.admin-kicker{font-size:.68rem;letter-spacing:.13em;font-weight:850;color:#d7f58c}.admin-large-icon{width:76px;height:76px;display:grid;place-items:center;margin:18px auto;border-radius:24px;background:linear-gradient(145deg,rgba(220,255,114,.18),rgba(220,255,114,.04));border:1px solid rgba(220,255,114,.2);font-size:2rem;box-shadow:0 12px 40px rgba(179,220,76,.09)}
.admin-auth-card h1{font-size:clamp(1.35rem,4vw,1.8rem);margin:8px 0}.admin-auth-card>p{font-size:.86rem;line-height:2;color:#9eaa9b;margin:0 auto 20px;max-width:360px}.admin-login-form{text-align:right}.admin-login-form label,.admin-search-form label{display:block;color:#c3d0bd;font-size:.78rem;font-weight:750;margin:14px 0 7px}.admin-login-form input,.admin-search-form input{width:100%;min-width:0;background:rgba(2,8,4,.48);border:1px solid rgba(255,255,255,.12);color:#f4f8ed;border-radius:14px;padding:13px 15px}.admin-login-form input:focus,.admin-search-form input:focus{border-color:rgba(220,255,114,.65);box-shadow:0 0 0 4px rgba(220,255,114,.09)}.admin-primary-btn{background:linear-gradient(130deg,#dcff72,#a9d94e)!important;color:#15200b!important;box-shadow:0 10px 28px rgba(184,225,86,.18)!important;font-weight:900;margin-top:14px}.admin-primary-btn:hover{filter:brightness(1.05)}.admin-privacy-note{margin:18px 0 12px;color:#899887;font-size:.7rem;line-height:1.9}.admin-back-link{display:inline-block;color:#d8f58e;font-size:.76rem;text-decoration:none;margin-top:10px}.admin-back-link:hover{text-decoration:underline}.admin-code-note{text-align:right;padding:16px;margin:18px 0;border:1px solid rgba(220,255,114,.14);border-radius:16px;background:rgba(220,255,114,.045)}.admin-code-note b,.admin-code-note code,.admin-code-note small{display:block}.admin-code-note b{font-size:.72rem;color:#d7f58c}.admin-code-note code{direction:ltr;text-align:left;margin:8px 0;color:#fff;font-size:.9rem}.admin-code-note small{color:#9aaa95;font-size:.7rem;line-height:1.8}
.admin-heading{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;padding:32px 5px 20px}.admin-heading h1{font-size:clamp(1.5rem,4vw,2.2rem);margin:7px 0 3px}.admin-heading p{font-size:.8rem;color:#9ba997;line-height:1.8}.admin-heading code,.admin-kade-meta code{direction:ltr;color:#e5ff9f;background:rgba(220,255,114,.08);padding:3px 7px;border-radius:7px}
.admin-stats-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}.admin-stat{min-width:0;padding:17px 18px;border:1px solid rgba(255,255,255,.095);border-radius:20px;background:linear-gradient(145deg,rgba(28,40,29,.87),rgba(15,22,17,.85));box-shadow:0 12px 35px rgba(0,0,0,.15);display:grid;gap:5px}.admin-stat>span{font-size:1.25rem}.admin-stat small{font-size:.72rem;color:#a4b19d}.admin-stat strong{font-size:clamp(1.5rem,3vw,2rem);color:#e0ff9a;font-weight:900;font-variant-numeric:tabular-nums}
.admin-toolbar-card{padding:17px 19px;margin:15px 0;border:1px solid rgba(255,255,255,.1);border-radius:20px;background:rgba(22,31,23,.76);backdrop-filter:blur(18px)}.admin-search-form label{margin:0 0 8px}.admin-search-row{display:flex;gap:8px}.admin-search-row input{flex:1}.admin-search-row .btn{flex:0 0 auto;margin:0;white-space:nowrap}.admin-result-meta{display:flex;justify-content:space-between;gap:10px;color:#a5b19f;font-size:.72rem;margin-top:12px}.admin-result-meta span{color:#d7e4cb}
.admin-kade-list{display:grid;gap:14px}.admin-kade-card{padding:19px;border:1px solid rgba(255,255,255,.1);border-radius:23px;background:linear-gradient(145deg,rgba(24,35,25,.88),rgba(12,19,14,.9));box-shadow:0 15px 42px rgba(0,0,0,.17);animation:lemonRise .35s ease both}.admin-kade-head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px}.admin-kade-title{display:flex;align-items:center;gap:12px;min-width:0}.admin-kade-avatar{width:47px;height:47px;flex:0 0 47px;display:grid;place-items:center;border-radius:16px;background:rgba(220,255,114,.09);border:1px solid rgba(220,255,114,.16);font-size:1.4rem}.admin-kade-title h2{font-size:1rem;overflow-wrap:anywhere}.admin-kade-meta{display:flex;flex-wrap:wrap;gap:7px 10px;margin-top:6px;color:#9aaa95;font-size:.68rem}.admin-kade-meta code{font-size:.68rem}.admin-kade-badges{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:6px}.admin-state,.admin-count-badge{display:inline-flex;padding:6px 9px;border-radius:999px;border:1px solid rgba(255,255,255,.1);font-size:.67rem;white-space:nowrap}.admin-state.active{color:#aaf2bd;background:rgba(70,196,117,.09);border-color:rgba(70,196,117,.18)}.admin-state.paused{color:#ffd38d;background:rgba(238,165,68,.09);border-color:rgba(238,165,68,.2)}.admin-count-badge{color:#e4f5c2;background:rgba(220,255,114,.06)}.admin-kade-bio{font-size:.75rem;color:#a4b29e;margin:12px 0;line-height:1.9}.admin-preview-title{font-size:.73rem;color:#d9e5cf;font-weight:800;margin:17px 0 8px}.admin-preview-list{display:grid;gap:7px}.admin-preview-message{display:flex;align-items:flex-start;gap:10px;padding:10px 12px;border-radius:14px;background:rgba(255,255,255,.035);border:1px solid rgba(255,255,255,.055);min-width:0}.admin-message-sticker{font-size:1.1rem;flex:0 0 auto}.admin-preview-copy{min-width:0;flex:1}.admin-preview-copy p{font-size:.78rem;line-height:1.85;white-space:pre-wrap;overflow-wrap:anywhere}.admin-preview-copy small{display:block;color:#879684;font-size:.65rem;margin-top:4px}.admin-message-flags{display:flex;gap:5px;font-size:.7rem;flex:0 0 auto;color:#dfff9b}.admin-no-messages{padding:15px;text-align:center;color:#82917f;background:rgba(255,255,255,.025);border-radius:13px;font-size:.75rem}.admin-kade-actions{display:flex;align-items:center;gap:14px;margin-top:14px;padding-top:13px;border-top:1px solid rgba(255,255,255,.07)}.admin-kade-actions .btn{margin:0}.admin-public-link{font-size:.72rem;color:#c8e68a;text-decoration:none}.admin-empty{text-align:center;padding:38px 15px;border:1px dashed rgba(220,255,114,.18);border-radius:20px;color:#9cab94}.admin-empty>div{font-size:2rem}.admin-empty h3{color:#edf5e5;margin:8px}.admin-empty p{font-size:.76rem}.admin-pagination{display:flex;align-items:center;justify-content:center;gap:18px;margin:22px 0}.admin-pagination a{padding:9px 14px;border:1px solid rgba(220,255,114,.2);border-radius:12px;color:#e0ff9a;background:rgba(220,255,114,.055);font-size:.75rem;text-decoration:none}.admin-pagination span{font-size:.75rem;color:#aebba6}.admin-footer{text-align:center;color:#758472;font-size:.68rem;line-height:1.9;padding:22px 8px}.admin-flash{margin:12px 0}
.admin-back-inline{margin:20px 2px 0}.admin-detail-summary{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:0 0 15px}.admin-detail-summary>div{padding:14px;border-radius:16px;background:rgba(220,255,114,.045);border:1px solid rgba(220,255,114,.11);display:grid;gap:4px}.admin-detail-summary small{color:#9baa94;font-size:.68rem}.admin-detail-summary strong{color:#e0ff9a;font-size:1.2rem}.admin-message-list{display:grid;gap:10px}.admin-full-message{padding:16px 17px;border:1px solid rgba(255,255,255,.09);border-radius:19px;background:linear-gradient(145deg,rgba(27,38,28,.85),rgba(14,21,16,.9));box-shadow:0 10px 30px rgba(0,0,0,.13)}.admin-full-message-top{display:flex;align-items:center;gap:10px}.admin-full-message-top>div:nth-child(2){display:grid;gap:3px;min-width:0}.admin-full-message-top b{font-size:.78rem}.admin-full-message-top small{font-size:.65rem;color:#84927f}.admin-full-message-content{font-size:.87rem;line-height:2;white-space:pre-wrap;overflow-wrap:anywhere;padding:13px 0}.admin-full-message-foot{display:flex;justify-content:space-between;gap:10px;border-top:1px solid rgba(255,255,255,.06);padding-top:9px;color:#8f9c88;font-size:.66rem}
@media(max-width:760px){.admin-shell,.admin-shell.admin-wide{width:calc(100% - 22px);padding-top:12px}.admin-stats-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.admin-stat{padding:13px;border-radius:16px}.admin-heading{align-items:flex-start;flex-direction:column;padding:25px 3px 16px}.admin-heading>.admin-secure-pill{align-self:flex-start}.admin-kade-head{flex-direction:column}.admin-kade-badges{justify-content:flex-start}.admin-kade-card{padding:15px}.admin-topbar{padding:10px 11px}.admin-brand{font-size:.82rem}.admin-kade-actions{align-items:flex-start;flex-direction:column;gap:10px}.admin-detail-summary{gap:7px}.admin-detail-summary>div{padding:11px}.admin-full-message{padding:13px}}
@media(max-width:420px){.admin-search-row{flex-wrap:wrap}.admin-search-row input{flex:1 1 100%}.admin-search-row .btn{flex:1}.admin-result-meta{flex-direction:column}.admin-secure-pill{font-size:.65rem}.admin-detail-summary{grid-template-columns:1fr 1fr}.admin-detail-summary>div:last-child{grid-column:1/-1}}
.admin-default-warning{padding:13px 16px;margin:12px 0;border:1px solid rgba(255,190,92,.25);border-radius:15px;background:rgba(255,170,55,.08);color:#ffd9a4;font-size:.78rem;line-height:1.9}.admin-default-warning b{direction:ltr;display:inline-block;color:#fff0d6}.admin-password-card{border-color:rgba(220,255,114,.16)}.admin-password-heading{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:13px}.admin-password-heading>div{display:grid;gap:4px}.admin-password-heading b{font-size:.9rem;color:#e4f5c7}.admin-password-heading small{font-size:.7rem;color:#9baa95;line-height:1.8}.admin-password-heading>span{font-size:.65rem;color:#e0ff9a;border:1px solid rgba(220,255,114,.18);background:rgba(220,255,114,.06);border-radius:999px;padding:6px 9px;white-space:nowrap}.admin-password-form{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;align-items:end}.admin-password-form>div{min-width:0}.admin-password-form label{display:block;color:#c3d0bd;font-size:.72rem;font-weight:750;margin:0 0 7px}.admin-password-form input{width:100%;min-width:0;background:rgba(2,8,4,.48);border:1px solid rgba(255,255,255,.12);color:#f4f8ed;border-radius:13px;padding:12px 13px}.admin-password-form .btn{grid-column:1/-1;justify-self:start;margin:2px 0 0}@media(max-width:760px){.admin-password-form{grid-template-columns:1fr}.admin-password-form .btn{grid-column:auto;width:100%}.admin-password-heading{align-items:flex-start;flex-direction:column}}
@media(prefers-reduced-motion:reduce){.admin-auth-card,.admin-kade-card{animation:none!important}}
"""

# ---------------------------------------------------------------------------
# Entry
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    with app.app_context():
        init_db()
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)

