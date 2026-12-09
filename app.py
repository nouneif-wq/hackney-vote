"""Urne — application de vote en ligne simple et auto-hébergeable.

Principes :
- chaque électeur reçoit un lien personnel à usage unique (jeton aléatoire) ;
- la base ne garde que l'empreinte SHA-256 du jeton, jamais le jeton lui-même ;
- le bulletin est stocké sans aucun lien avec l'électeur (ni identifiant, ni horodatage,
  table sans rowid et clé aléatoire, donc l'ordre d'insertion ne trahit rien) ;
- chaque votant reçoit un code reçu ; après la clôture, l'urne est publiée
  (code reçu + choix) pour que chacun vérifie que son bulletin a été compté.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
from email.message import EmailMessage
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

DATA_DIR = os.environ.get("DATA_DIR", "/data")
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "vote.db")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
# Compte super-administrateur principal, défini dans .env (ne peut pas être supprimé depuis l'interface)
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin").strip().lower() or "admin"
MIN_PASSWORD_LEN = 10
BASE_URL = os.environ.get("BASE_URL", "http://localhost:8080").rstrip("/")
APP_NAME = os.environ.get("APP_NAME", "Hackney Santé")


def load_secret_key():
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    path = os.path.join(DATA_DIR, "secret_key")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        key = secrets.token_hex(32)
        with os.fdopen(fd, "w") as f:
            f.write(key)
        return key
    except FileExistsError:
        with open(path) as f:
            return f.read().strip()


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=BASE_URL.startswith("https://"),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS elections (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'draft',          -- draft | open | closed
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS questions (
    id INTEGER PRIMARY KEY,
    election_id TEXT NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    text TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS options (
    id INTEGER PRIMARY KEY,
    question_id INTEGER NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    text TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS voters (
    id INTEGER PRIMARY KEY,
    election_id TEXT NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    has_voted INTEGER NOT NULL DEFAULT 0,
    UNIQUE (election_id, email)
);
CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    is_super INTEGER NOT NULL DEFAULT 0,       -- 1 = peut gérer les autres administrateurs
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
-- Aucun lien avec voters : pas d'id électeur, pas d'horodatage, pas de rowid.
CREATE TABLE IF NOT EXISTS ballots (
    id TEXT PRIMARY KEY,
    election_id TEXT NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
    receipt TEXT NOT NULL,
    payload TEXT NOT NULL
) WITHOUT ROWID;
"""


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


with connect() as _c:
    _c.executescript(SCHEMA)


def db():
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


# ---------- Sécurité : CSRF, admin ----------

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


@app.context_processor
def inject():
    return {"csrf": csrf_token, "app_name": APP_NAME}


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
            abort(400, "Jeton de sécurité invalide. Rechargez la page et réessayez.")


def current_admin():
    """Renvoie l'admin connecté (dict) ou None. Un compte supprimé est déconnecté aussitôt."""
    if not session.get("admin"):
        return None
    if session.get("admin_id") is None:  # super-admin principal défini dans .env
        return {"id": None, "username": ADMIN_USERNAME, "is_super": True}
    row = db().execute("SELECT id, username, is_super FROM admins WHERE id = ?",
                       (session["admin_id"],)).fetchone()
    if row is None:
        session.clear()
        return None
    session["admin_super"] = bool(row["is_super"])
    return {"id": row["id"], "username": row["username"], "is_super": bool(row["is_super"])}


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        g.admin = current_admin()
        if g.admin is None:
            return redirect(url_for("admin_login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


def super_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        g.admin = current_admin()
        if g.admin is None:
            return redirect(url_for("admin_login", next=request.path))
        if not g.admin["is_super"]:
            abort(403, "Réservé aux super-administrateurs.")
        return view(*args, **kwargs)
    return wrapper


def check_new_password(pw, confirm):
    if len(pw) < MIN_PASSWORD_LEN:
        raise ValueError(f"Le mot de passe doit faire au moins {MIN_PASSWORD_LEN} caractères.")
    if pw != confirm:
        raise ValueError("Les deux mots de passe ne correspondent pas.")


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


# ---------- Données ----------

def get_election(eid):
    e = db().execute("SELECT * FROM elections WHERE id = ?", (eid,)).fetchone()
    if e is None:
        abort(404)
    return e


def get_questions(eid):
    qs = []
    for q in db().execute(
            "SELECT * FROM questions WHERE election_id = ? ORDER BY position", (eid,)):
        opts = db().execute(
            "SELECT * FROM options WHERE question_id = ? ORDER BY position", (q["id"],)).fetchall()
        qs.append({"id": q["id"], "text": q["text"], "options": opts})
    return qs


def parse_questions(text):
    """Bloc = question sur la 1re ligne, une option par ligne ; blocs séparés par une ligne vide."""
    text = text.replace("\r\n", "\n").strip()
    blocks = [b for b in re.split(r"\n\s*\n", text) if b.strip()]
    result = []
    for block in blocks:
        lines = [l.strip().lstrip("-*•").strip() for l in block.splitlines() if l.strip()]
        if len(lines) < 3:
            raise ValueError(f"La question « {lines[0]} » doit avoir au moins 2 options.")
        if len(set(lines[1:])) != len(lines[1:]):
            raise ValueError(f"La question « {lines[0]} » contient deux options identiques.")
        result.append((lines[0], lines[1:]))
    if not result:
        raise ValueError("Ajoutez au moins une question.")
    return result


def compute_results(eid, questions):
    counts = {q["id"]: {o["id"]: 0 for o in q["options"]} for q in questions}
    ballots = db().execute(
        "SELECT receipt, payload FROM ballots WHERE election_id = ? ORDER BY receipt", (eid,)).fetchall()
    for b in ballots:
        for qid, oid in json.loads(b["payload"]).items():
            qid, oid = int(qid), int(oid)
            if qid in counts and oid in counts[qid]:
                counts[qid][oid] += 1
    return counts, ballots


# ---------- E-mail (optionnel) ----------

def smtp_configured():
    return bool(os.environ.get("SMTP_HOST"))


def send_invitations(election, links):
    host = os.environ["SMTP_HOST"]
    port = int(os.environ.get("SMTP_PORT", "587"))
    mode = os.environ.get("SMTP_TLS", "starttls").lower()
    user = os.environ.get("SMTP_USER")
    password = os.environ.get("SMTP_PASSWORD")
    sender = os.environ.get("SMTP_FROM", user or f"vote@{host}")
    sent, failed = 0, []
    smtp_cls = smtplib.SMTP_SSL if mode == "ssl" else smtplib.SMTP
    with smtp_cls(host, port, timeout=30) as s:
        if mode == "starttls":
            s.starttls()
        if user:
            s.login(user, password or "")
        for email, link in links:
            msg = EmailMessage()
            msg["Subject"] = f"Vote : {election['title']}"
            msg["From"] = sender
            msg["To"] = email
            msg.set_content(
                f"Bonjour,\n\nVous êtes invité(e) à voter pour « {election['title']} ».\n\n"
                f"Votre lien personnel (ne le transférez pas) :\n{link}\n\n"
                "Ce lien ne fonctionne qu'une seule fois. Votre vote est anonyme : "
                "il est enregistré sans lien avec votre adresse.\n\n"
                f"Sportivement,\n{APP_NAME} — Est. 1997\n")
            try:
                s.send_message(msg)
                sent += 1
            except smtplib.SMTPException:
                failed.append(email)
    return sent, failed


# ---------- Administration ----------

@app.get("/")
def index():
    return redirect(url_for("admin_home"))


@app.get("/healthz")
def healthz():
    return "ok"


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        who = None
        if username == ADMIN_USERNAME:
            if ADMIN_PASSWORD and hmac.compare_digest(password, ADMIN_PASSWORD):
                who = {"id": None, "username": ADMIN_USERNAME, "is_super": True}
        else:
            row = db().execute("SELECT * FROM admins WHERE username = ?", (username,)).fetchone()
            if row and check_password_hash(row["password_hash"], password):
                who = {"id": row["id"], "username": row["username"], "is_super": bool(row["is_super"])}
            elif row is None:
                check_password_hash(DUMMY_HASH, password)  # même durée qu'un compte existant
        if who:
            session.clear()
            session.update(admin=True, admin_id=who["id"], admin_name=who["username"],
                           admin_super=who["is_super"])
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/admin") else url_for("admin_home"))
        flash("Identifiant ou mot de passe incorrect.", "error")
    return render_template("login.html")


DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


# ---------- Gestion des administrateurs ----------

@app.route("/admin/users", methods=["GET", "POST"])
@super_required
def admin_users():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        try:
            if not re.fullmatch(r"[a-z0-9._@-]{3,64}", username):
                raise ValueError("Identifiant : 3 à 64 caractères (lettres, chiffres, . _ - @), sans espace.")
            if username == ADMIN_USERNAME:
                raise ValueError("Cet identifiant est réservé au super-administrateur principal.")
            check_new_password(request.form.get("password", ""), request.form.get("confirm", ""))
            db().execute(
                "INSERT INTO admins (username, password_hash, is_super, created_by) VALUES (?, ?, ?, ?)",
                (username, generate_password_hash(request.form["password"]),
                 1 if request.form.get("is_super") else 0, g.admin["username"]))
            flash(f"Compte « {username} » créé. Transmettez-lui son mot de passe en privé.", "ok")
            return redirect(url_for("admin_users"))
        except sqlite3.IntegrityError:
            flash("Cet identifiant existe déjà.", "error")
        except ValueError as err:
            flash(str(err), "error")
    admins = db().execute("SELECT * FROM admins ORDER BY username").fetchall()
    return render_template("admin_users.html", admins=admins, main_admin=ADMIN_USERNAME,
                           min_len=MIN_PASSWORD_LEN)


@app.post("/admin/users/<int:uid>/delete")
@super_required
def admin_user_delete(uid):
    if uid == g.admin["id"]:
        flash("Vous ne pouvez pas supprimer votre propre compte.", "error")
    else:
        db().execute("DELETE FROM admins WHERE id = ?", (uid,))
        flash("Compte supprimé.", "ok")
    return redirect(url_for("admin_users"))


@app.post("/admin/users/<int:uid>/password")
@super_required
def admin_user_reset(uid):
    try:
        check_new_password(request.form.get("password", ""), request.form.get("confirm", ""))
        db().execute("UPDATE admins SET password_hash = ? WHERE id = ?",
                     (generate_password_hash(request.form["password"]), uid))
        flash("Mot de passe réinitialisé.", "ok")
    except ValueError as err:
        flash(str(err), "error")
    return redirect(url_for("admin_users"))


@app.post("/admin/users/<int:uid>/role")
@super_required
def admin_user_role(uid):
    if uid == g.admin["id"]:
        flash("Vous ne pouvez pas changer votre propre rôle.", "error")
    else:
        db().execute("UPDATE admins SET is_super = 1 - is_super WHERE id = ?", (uid,))
        flash("Rôle modifié.", "ok")
    return redirect(url_for("admin_users"))


@app.route("/admin/account", methods=["GET", "POST"])
@admin_required
def admin_account():
    if request.method == "POST":
        if g.admin["id"] is None:
            flash("Le mot de passe du compte principal se change dans le fichier .env (ADMIN_PASSWORD).", "error")
        else:
            row = db().execute("SELECT password_hash FROM admins WHERE id = ?", (g.admin["id"],)).fetchone()
            try:
                if not check_password_hash(row["password_hash"], request.form.get("current", "")):
                    raise ValueError("Mot de passe actuel incorrect.")
                check_new_password(request.form.get("password", ""), request.form.get("confirm", ""))
                db().execute("UPDATE admins SET password_hash = ? WHERE id = ?",
                             (generate_password_hash(request.form["password"]), g.admin["id"]))
                flash("Mot de passe modifié.", "ok")
                return redirect(url_for("admin_home"))
            except ValueError as err:
                flash(str(err), "error")
    return render_template("admin_account.html", min_len=MIN_PASSWORD_LEN)


@app.post("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))


@app.get("/admin")
@admin_required
def admin_home():
    elections = db().execute("""
        SELECT e.*,
               (SELECT COUNT(*) FROM voters v WHERE v.election_id = e.id) AS n_voters,
               (SELECT COUNT(*) FROM ballots b WHERE b.election_id = e.id) AS n_ballots
        FROM elections e ORDER BY created_at DESC""").fetchall()
    return render_template("admin_home.html", elections=elections)


# Scrutin proposé par défaut : à compléter avec les vrais noms des candidats.
DEFAULT_ELECTION = {
    "title": "Élection du Coordinateur et du Trésorier",
    "description": ("Les membres de Hackney Santé sont appelés à élire leur Coordinateur "
                    "et leur Trésorier. Un seul choix par poste. Le vote est anonyme."),
    "questions": ("Qui élisez-vous au poste de Coordinateur ?\n"
                  "Nom du candidat 1\nNom du candidat 2\nVote blanc\n\n"
                  "Qui élisez-vous au poste de Trésorier ?\n"
                  "Nom du candidat 1\nNom du candidat 2\nVote blanc"),
}


@app.route("/admin/new", methods=["GET", "POST"])
@admin_required
def admin_new():
    form = dict(DEFAULT_ELECTION)
    if request.method == "POST":
        form = {k: request.form.get(k, "").strip() for k in form}
        try:
            if not form["title"]:
                raise ValueError("Le titre est obligatoire.")
            parsed = parse_questions(form["questions"])
            if "Nom du candidat" in form["questions"]:
                raise ValueError("Remplacez « Nom du candidat… » par les vrais noms des candidats.")
        except ValueError as err:
            flash(str(err), "error")
            return render_template("admin_new.html", form=form)
        eid = secrets.token_urlsafe(8)
        conn = db()
        conn.execute("BEGIN")
        conn.execute("INSERT INTO elections (id, title, description) VALUES (?, ?, ?)",
                     (eid, form["title"], form["description"]))
        for qi, (qtext, opts) in enumerate(parsed):
            qid = conn.execute("INSERT INTO questions (election_id, position, text) VALUES (?, ?, ?)",
                               (eid, qi, qtext)).lastrowid
            for oi, otext in enumerate(opts):
                conn.execute("INSERT INTO options (question_id, position, text) VALUES (?, ?, ?)",
                             (qid, oi, otext))
        conn.execute("COMMIT")
        flash("Scrutin créé. Ajoutez maintenant les électeurs.", "ok")
        return redirect(url_for("admin_election", eid=eid))
    return render_template("admin_new.html", form=form)


@app.get("/admin/e/<eid>")
@admin_required
def admin_election(eid):
    e = get_election(eid)
    voters = db().execute(
        "SELECT email, has_voted FROM voters WHERE election_id = ? ORDER BY email", (eid,)).fetchall()
    n_ballots = db().execute("SELECT COUNT(*) FROM ballots WHERE election_id = ?", (eid,)).fetchone()[0]
    return render_template("admin_election.html", e=e, questions=get_questions(eid),
                           voters=voters, n_ballots=n_ballots, smtp=smtp_configured(),
                           base_url=BASE_URL)


@app.post("/admin/e/<eid>/voters")
@admin_required
def admin_add_voters(eid):
    e = get_election(eid)
    if e["status"] == "closed":
        flash("Le scrutin est clos.", "error")
        return redirect(url_for("admin_election", eid=eid))
    raw = re.split(r"[\s,;]+", request.form.get("emails", ""))
    emails = sorted({x.strip().lower() for x in raw if x.strip()})
    invalid = [x for x in emails if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", x)]
    emails = [x for x in emails if x not in invalid]
    links, skipped = [], []
    conn = db()
    conn.execute("BEGIN IMMEDIATE")
    for email in emails:
        token = secrets.token_urlsafe(32)
        th = hash_token(token)
        row = conn.execute("SELECT has_voted FROM voters WHERE election_id = ? AND email = ?",
                           (eid, email)).fetchone()
        if row is None:
            conn.execute("INSERT INTO voters (election_id, email, token_hash) VALUES (?, ?, ?)",
                         (eid, email, th))
        elif row["has_voted"]:
            skipped.append(email)
            continue
        else:  # électeur déjà inscrit qui n'a pas voté : nouveau lien, l'ancien est invalidé
            conn.execute("UPDATE voters SET token_hash = ? WHERE election_id = ? AND email = ?",
                         (th, eid, email))
        links.append((email, f"{BASE_URL}{url_for('vote', token=token)}"))
    conn.execute("COMMIT")

    mail_result = None
    if links and request.form.get("send_email") and smtp_configured():
        try:
            mail_result = send_invitations(e, links)
        except (OSError, smtplib.SMTPException) as err:
            flash(f"Échec de l'envoi des e-mails : {err}", "error")
    return render_template("voters_created.html", e=e, links=links, skipped=skipped,
                           invalid=invalid, mail_result=mail_result)


@app.post("/admin/e/<eid>/status")
@admin_required
def admin_status(eid):
    e = get_election(eid)
    action = request.form.get("action")
    transitions = {("draft", "open"): "open", ("open", "close"): "closed"}
    new = transitions.get((e["status"], action))
    if new is None:
        abort(400)
    if new == "open":
        n = db().execute("SELECT COUNT(*) FROM voters WHERE election_id = ?", (eid,)).fetchone()[0]
        if n == 0:
            flash("Ajoutez au moins un électeur avant d'ouvrir le scrutin.", "error")
            return redirect(url_for("admin_election", eid=eid))
    db().execute("UPDATE elections SET status = ? WHERE id = ?", (new, eid))
    flash("Scrutin ouvert : les électeurs peuvent voter." if new == "open"
          else "Scrutin clos : les résultats et l'urne sont publiés.", "ok")
    return redirect(url_for("admin_election", eid=eid))


@app.post("/admin/e/<eid>/delete")
@admin_required
def admin_delete(eid):
    get_election(eid)
    db().execute("DELETE FROM elections WHERE id = ?", (eid,))
    flash("Scrutin supprimé.", "ok")
    return redirect(url_for("admin_home"))


# ---------- Vote ----------

@app.route("/vote/<token>", methods=["GET", "POST"])
def vote(token):
    th = hash_token(token)
    voter = db().execute("SELECT * FROM voters WHERE token_hash = ?", (th,)).fetchone()
    if voter is None:
        return render_template("message.html", title="Lien invalide",
                               text="Ce lien de vote n'existe pas ou a été remplacé par un nouveau lien."), 404
    e = get_election(voter["election_id"])
    if voter["has_voted"]:
        return render_template("message.html", title="Vous avez déjà voté",
                               text="Votre bulletin a bien été enregistré. Chaque lien ne sert qu'une fois.")
    if e["status"] != "open":
        text = ("Le scrutin n'est pas encore ouvert. Réessayez plus tard avec le même lien."
                if e["status"] == "draft" else "Le scrutin est clos.")
        return render_template("message.html", title=e["title"], text=text)

    questions = get_questions(e["id"])
    if request.method == "POST":
        payload = {}
        for q in questions:
            choice = request.form.get(f"q{q['id']}", "")
            valid = {str(o["id"]) for o in q["options"]}
            if choice not in valid:
                flash("Répondez à toutes les questions.", "error")
                return render_template("vote.html", e=e, questions=questions, token=token)
            payload[str(q["id"])] = int(choice)

        receipt = "-".join(secrets.token_hex(2).upper() for _ in range(3))
        conn = db()
        conn.execute("BEGIN IMMEDIATE")
        # Vérifie de nouveau dans la transaction (double clic, scrutin clos entre-temps…)
        status = conn.execute("SELECT status FROM elections WHERE id = ?", (e["id"],)).fetchone()[0]
        updated = conn.execute(
            "UPDATE voters SET has_voted = 1 WHERE token_hash = ? AND has_voted = 0", (th,)).rowcount
        if status != "open" or updated != 1:
            conn.execute("ROLLBACK")
            return render_template("message.html", title="Vote non enregistré",
                                   text="Ce lien a déjà servi ou le scrutin vient d'être clos.")
        conn.execute("INSERT INTO ballots (id, election_id, receipt, payload) VALUES (?, ?, ?, ?)",
                     (secrets.token_hex(16), e["id"], receipt, json.dumps(payload, sort_keys=True)))
        conn.execute("COMMIT")

        chosen = [(q["text"], next(o["text"] for o in q["options"] if o["id"] == payload[str(q["id"])]))
                  for q in questions]
        return render_template("receipt.html", e=e, receipt=receipt, chosen=chosen)
    return render_template("vote.html", e=e, questions=questions, token=token)


# ---------- Pages publiques après clôture ----------

@app.get("/e/<eid>/resultats")
def results(eid):
    e = get_election(eid)
    if e["status"] != "closed" and not session.get("admin"):
        return render_template("message.html", title=e["title"],
                               text="Les résultats seront publiés à la clôture du scrutin.")
    questions = get_questions(eid)
    if e["status"] != "closed":  # l'admin ne voit pas non plus de résultats partiels
        return render_template("message.html", title=e["title"],
                               text="Les résultats ne sont calculés qu'après la clôture.")
    counts, ballots = compute_results(eid, questions)
    n_voters = db().execute("SELECT COUNT(*) FROM voters WHERE election_id = ?", (eid,)).fetchone()[0]
    return render_template("results.html", e=e, questions=questions, counts=counts,
                           n_ballots=len(ballots), n_voters=n_voters)


@app.get("/e/<eid>/urne")
def ballot_box(eid):
    e = get_election(eid)
    if e["status"] != "closed":
        return render_template("message.html", title=e["title"],
                               text="L'urne sera publiée à la clôture du scrutin.")
    questions = get_questions(eid)
    labels = {o["id"]: o["text"] for q in questions for o in q["options"]}
    _, ballots = compute_results(eid, questions)
    rows = []
    for b in ballots:
        p = json.loads(b["payload"])
        rows.append((b["receipt"], [labels.get(int(p.get(str(q["id"]), 0)), "?") for q in questions]))
    q_receipt = request.args.get("recu", "").strip().upper()
    return render_template("urne.html", e=e, questions=questions, rows=rows, q_receipt=q_receipt)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
