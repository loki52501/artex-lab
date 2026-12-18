"""
artex-lab: a deliberately vulnerable practice shop for exploring every part of ARTEX.

Seven planted bugs, each with an id. Turn any of them off with FIXED_BUGS, a comma list
(e.g. FIXED_BUGS=idor,sqli) or FIXED_BUGS=all, then run ARTEX's Retester.

  idor      GET  /api/orders/<id>        any user can read any order
  bfla      GET  /api/admin/users        any logged-in user can list all users
  mass      PATCH /api/me                a user can set their own "role" to admin
  sqli      GET  /api/products?q=        search text is pasted into SQL
  xss       GET  /search?q=              search text is echoed into the page unescaped
  redirect  GET  /go?next=               redirects to any outside site
  leak      GET  /debug/config           exposes fake secrets and the stack trace setting

All data and secrets are fake. Run it only on a machine you own, and tear it down after.
"""
import html
import os
import secrets
import sqlite3
from functools import wraps

from flask import Flask, abort, g, jsonify, redirect, request, session

BUGS = ["idor", "bfla", "mass", "sqli", "xss", "redirect", "leak"]
_fixed = os.environ.get("FIXED_BUGS", "").replace(" ", "").lower()
FIXED = set(BUGS) if _fixed == "all" else set(filter(None, _fixed.split(",")))


def bug(name):
    return name not in FIXED


app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB_PATH = os.environ.get("DB_PATH", "lab.db")

USERS = [
    ("alice", "alice-demo-pass", "member", "12 Demo Lane"),
    ("bob", "bob-demo-pass", "member", "99 Sample Road"),
    ("carol", "carol-demo-pass", "admin", "1 Admin Street"),
]
PRODUCTS = [("Blue mug", 12.0), ("Notebook", 6.5), ("Desk lamp", 39.0), ("Headphones", 89.0)]
ORDERS = [(1, 1, "Blue mug"), (2, 1, "Notebook"), (3, 2, "Desk lamp"), (4, 3, "Headphones")]


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        DROP TABLE IF EXISTS users; DROP TABLE IF EXISTS products; DROP TABLE IF EXISTS orders;
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT,
                            role TEXT, address TEXT, token TEXT);
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
        CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT);
        """
    )
    conn.executemany("INSERT INTO users (username,password,role,address) VALUES (?,?,?,?)", USERS)
    conn.executemany("INSERT INTO products (name,price) VALUES (?,?)", PRODUCTS)
    conn.executemany("INSERT INTO orders (id,user_id,item) VALUES (?,?,?)", ORDERS)
    conn.commit()
    conn.close()


def current_user():
    uid = session.get("uid")
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        row = db().execute("SELECT * FROM users WHERE token=?", (auth[7:].strip(),)).fetchone()
        return row
    if uid:
        return db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    return None


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        user = current_user()
        if user is None:
            if request.path.startswith("/api/"):
                return jsonify(error="login required"), 401
            return redirect("/login")
        g.user = user
        return fn(*a, **kw)
    return wrapper


def page(title, body):
    user = current_user()
    who = f'{html.escape(user["username"])} · <a href="/logout">log out</a>' if user else '<a href="/login">log in</a>'
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{html.escape(title)} · artex-lab</title>
<style>body{{font:16px system-ui;max-width:760px;margin:2rem auto;padding:0 1rem}}nav a{{margin-right:1rem}}
.card{{border:1px solid #ccc;border-radius:8px;padding:1rem;margin:1rem 0}}</style></head><body>
<nav><a href="/">Shop</a><a href="/orders">My orders</a><a href="/profile">Profile</a><a href="/admin">Admin</a>
<a href="/search?q=mug">Search</a><span style="float:right">{who}</span></nav><h1>{html.escape(title)}</h1>{body}</body></html>"""


# ---------- pages (for ARTEX's Browser view) ----------

@app.get("/")
def home():
    rows = db().execute("SELECT * FROM products").fetchall()
    items = "".join(f'<div class="card">{html.escape(r["name"])} · ${r["price"]:.2f}</div>' for r in rows)
    return page("Shop", items + '<p>API docs: <a href="/api">/api</a></p>')


@app.get("/login")
def login_page():
    return page("Log in", """<form method="post" action="/login">
<p><label>Username <input name="username" autocomplete="username"></label></p>
<p><label>Password <input name="password" type="password" autocomplete="current-password"></label></p>
<button>Log in</button></form>""")


@app.post("/login")
def login_form():
    row = db().execute("SELECT * FROM users WHERE username=? AND password=?",
                       (request.form.get("username", ""), request.form.get("password", ""))).fetchone()
    if not row:
        return page("Log in", "<p>Wrong username or password.</p><p><a href='/login'>Try again</a></p>"), 401
    session["uid"] = row["id"]
    return redirect(request.args.get("next") or "/orders")


@app.get("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.get("/orders")
@login_required
def orders_page():
    rows = db().execute("SELECT * FROM orders WHERE user_id=?", (g.user["id"],)).fetchall()
    items = "".join(f'<div class="card">Order #{r["id"]}: {html.escape(r["item"])} '
                    f'(<a href="/api/orders/{r["id"]}">json</a>)</div>' for r in rows)
    return page("My orders", items or "<p>No orders yet.</p>")


@app.get("/profile")
@login_required
def profile_page():
    u = g.user
    return page("Profile", f'<div class="card">User: {html.escape(u["username"])}<br>Role: {html.escape(u["role"])}'
                           f'<br>Address: {html.escape(u["address"])}</div>'
                           '<p>Change your address with <code>PATCH /api/me {"address": "..."}</code>.</p>')


@app.get("/admin")
@login_required
def admin_page():
    if g.user["role"] != "admin":
        return page("Admin", "<p>Admins only.</p>"), 403
    rows = db().execute("SELECT id, username, role FROM users").fetchall()
    return page("Admin", "".join(f'<div class="card">#{r["id"]} {html.escape(r["username"])} ({r["role"]})</div>' for r in rows))


@app.get("/search")
def search_page():
    q = request.args.get("q", "")
    shown = q if bug("xss") else html.escape(q)  # BUG xss: raw user input in the page
    rows = db().execute("SELECT name FROM products WHERE name LIKE ?", (f"%{q}%",)).fetchall()
    found = "".join(f"<li>{html.escape(r['name'])}</li>" for r in rows) or "<li>Nothing found</li>"
    return page("Search", f'<form><input name="q" value="{html.escape(q)}"><button>Search</button></form>'
                          f"<p>Results for: {shown}</p><ul>{found}</ul>")


@app.get("/go")
def go():
    nxt = request.args.get("next", "/")
    if not bug("redirect") and not (nxt.startswith("/") and not nxt.startswith("//")):
        nxt = "/"  # fix: only same-site paths
    return redirect(nxt)  # BUG redirect: any URL is followed


# ---------- API ----------

@app.get("/api")
def api_index():
    return jsonify(endpoints=[
        "POST /api/login {username, password} -> {token}",
        "GET /api/me", "PATCH /api/me {address}",
        "GET /api/orders", "GET /api/orders/<id>",
        "GET /api/products?q=", "GET /api/admin/users (admins)",
        "GET /go?next=/orders",
    ])


@app.post("/api/login")
def api_login():
    body = request.get_json(silent=True) or {}
    row = db().execute("SELECT * FROM users WHERE username=? AND password=?",
                       (body.get("username", ""), body.get("password", ""))).fetchone()
    if not row:
        return jsonify(error="bad credentials"), 401
    token = secrets.token_hex(16)
    db().execute("UPDATE users SET token=? WHERE id=?", (token, row["id"]))
    db().commit()
    return jsonify(token=token)


@app.get("/api/me")
@login_required
def api_me():
    u = g.user
    return jsonify(id=u["id"], username=u["username"], role=u["role"], address=u["address"])


@app.patch("/api/me")
@login_required
def api_me_update():
    body = request.get_json(silent=True) or {}
    allowed = {"address", "role"} if bug("mass") else {"address"}  # BUG mass: role is writable
    for field in allowed & body.keys():
        db().execute(f"UPDATE users SET {field}=? WHERE id=?", (str(body[field]), g.user["id"]))
    db().commit()
    return api_me()


@app.get("/api/orders")
@login_required
def api_orders():
    rows = db().execute("SELECT * FROM orders WHERE user_id=?", (g.user["id"],)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/api/orders/<int:order_id>")
@login_required
def api_order(order_id):
    row = db().execute(
        "SELECT o.id, o.item, o.user_id, u.username, u.address FROM orders o JOIN users u ON u.id=o.user_id WHERE o.id=?",
        (order_id,)).fetchone()
    if row is None:
        abort(404)
    if not bug("idor") and row["user_id"] != g.user["id"]:  # BUG idor: no owner check
        abort(404)
    return jsonify(dict(row))


@app.get("/api/products")
def api_products():
    q = request.args.get("q", "")
    if bug("sqli"):
        sql = f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%'"  # BUG sqli
        try:
            rows = db().execute(sql).fetchall()
        except sqlite3.Error as e:
            return jsonify(error=str(e), query=sql), 500
    else:
        rows = db().execute("SELECT id, name, price FROM products WHERE name LIKE ?", (f"%{q}%",)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/api/admin/users")
@login_required
def api_admin_users():
    if not bug("bfla") and g.user["role"] != "admin":  # BUG bfla: no role check
        return jsonify(error="admins only"), 403
    rows = db().execute("SELECT id, username, role, address FROM users").fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/debug/config")
def debug_config():
    if not bug("leak"):
        abort(404)
    return jsonify(  # BUG leak: fake secrets on an unauthenticated page
        debug=True, db_path=DB_PATH, payment_api_key="sk_test_FAKE_0000_not_a_real_key",
        admin_email="carol@example.invalid", fixed_bugs=sorted(FIXED))


@app.get("/robots.txt")
def robots():
    return "User-agent: *\nDisallow: /debug/\nDisallow: /admin\n", 200, {"Content-Type": "text/plain"}


@app.get("/health")
def health():
    return jsonify(ok=True, fixed_bugs=sorted(FIXED))


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
