import os, sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash

APP_SECRET = os.environ.get("APP_SECRET", "CHANGE_THIS_SECRET_BEFORE_DEPLOYING")
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
DB_PATH = os.environ.get("DB_PATH", "ziad_script.db")
VODAFONE_CASH_NUMBER = os.environ.get("VODAFONE_CASH_NUMBER", "أضف رقم فودافون كاش من إعدادات الاستضافة")

app = Flask(__name__)
app.secret_key = APP_SECRET
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0,
            subscription_until TEXT
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS payments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            transaction_ref TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )""")
        # Create admin only when a password is explicitly configured.
        if ADMIN_PASSWORD:
            row = con.execute("SELECT id FROM users WHERE username=?", (ADMIN_USERNAME,)).fetchone()
            if not row:
                con.execute("INSERT INTO users(username,password_hash,is_admin) VALUES(?,?,1)",
                            (ADMIN_USERNAME, generate_password_hash(ADMIN_PASSWORD)))

def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    with db() as con:
        return con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_user():
            flash("سجّل الدخول أولاً.")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user or not user["is_admin"]:
            flash("هذه الصفحة للمسؤول فقط.")
            return redirect(url_for("index"))
        return fn(*args, **kwargs)
    return wrapped

def subscribed(user):
    if not user or not user["subscription_until"]:
        return False
    try:
        end = datetime.fromisoformat(user["subscription_until"])
        return end > datetime.now(timezone.utc)
    except ValueError:
        return False

@app.context_processor
def inject_globals():
    return {"user": current_user, "is_subscribed": subscribed}

@app.route("/")
def index():
    return render_template("index.html", vodafone_number=VODAFONE_CASH_NUMBER)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if len(username) < 3 or len(password) < 8:
            flash("اسم المستخدم 3 أحرف على الأقل وكلمة المرور 8 أحرف على الأقل.")
            return render_template("register.html")
        try:
            with db() as con:
                con.execute("INSERT INTO users(username,password_hash) VALUES(?,?)",
                            (username, generate_password_hash(password)))
            flash("تم إنشاء الحساب. سجّل الدخول للمتابعة.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("اسم المستخدم مستخدم بالفعل.")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with db() as con:
            found = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if found and check_password_hash(found["password_hash"], password):
            session.clear()
            session["user_id"] = found["id"]
            return redirect(url_for("dashboard"))
        flash("بيانات الدخول غير صحيحة.")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/dashboard")
@login_required
def dashboard():
    u = current_user()
    with db() as con:
        payments = con.execute("SELECT * FROM payments WHERE user_id=? ORDER BY id DESC", (u["id"],)).fetchall()
    return render_template("dashboard.html", payments=payments, active=subscribed(u))

@app.route("/subscribe", methods=["GET", "POST"])
@login_required
def subscribe():
    if request.method == "POST":
        ref = request.form.get("transaction_ref", "").strip()
        if len(ref) < 4:
            flash("اكتب رقم العملية أو مرجع التحويل بشكل صحيح.")
            return redirect(url_for("subscribe"))
        with db() as con:
            con.execute("INSERT INTO payments(user_id,transaction_ref,created_at) VALUES(?,?,?)",
                        (current_user()["id"], ref, datetime.now(timezone.utc).isoformat()))
        flash("وصل طلبك للمراجعة. لن يتفعل الاشتراك إلا بعد التحقق من وصول المبلغ.")
        return redirect(url_for("dashboard"))
    return render_template("subscribe.html", vodafone_number=VODAFONE_CASH_NUMBER)

@app.route("/service", methods=["GET", "POST"])
@login_required
def service():
    u = current_user()
    if not subscribed(u):
        flash("الخدمة متاحة للمشتركين ذوي الاشتراك الساري فقط.")
        return redirect(url_for("subscribe"))
    # Safe placeholder: replace this function with the actual, authorized service logic.
    result = None
    if request.method == "POST":
        result = "تم استلام طلب التشغيل. لم يتم ربط السكريبت الفعلي بعد."
    return render_template("service.html", result=result)

@app.route("/admin")
@admin_required
def admin():
    with db() as con:
        rows = con.execute("""SELECT payments.*, users.username FROM payments
                              JOIN users ON users.id=payments.user_id
                              ORDER BY payments.id DESC""").fetchall()
        members = con.execute("SELECT id,username,subscription_until FROM users WHERE is_admin=0 ORDER BY id DESC").fetchall()
    return render_template("admin.html", payments=rows, members=members)

@app.route("/admin/payment/<int:payment_id>/<action>", methods=["POST"])
@admin_required
def review_payment(payment_id, action):
    if action not in ("approve", "reject"):
        return redirect(url_for("admin"))
    with db() as con:
        payment = con.execute("SELECT * FROM payments WHERE id=?", (payment_id,)).fetchone()
        if not payment or payment["status"] != "pending":
            flash("طلب الدفع غير موجود أو تمت مراجعته.")
            return redirect(url_for("admin"))
        if action == "approve":
            user = con.execute("SELECT subscription_until FROM users WHERE id=?", (payment["user_id"],)).fetchone()
            now = datetime.now(timezone.utc)
            if user["subscription_until"]:
                try:
                    old_end = datetime.fromisoformat(user["subscription_until"])
                    if old_end > now:
                        now = old_end
                except ValueError:
                    pass
            end = (now + timedelta(days=30)).isoformat()
            con.execute("UPDATE users SET subscription_until=? WHERE id=?", (end, payment["user_id"]))
            con.execute("UPDATE payments SET status='approved' WHERE id=?", (payment_id,))
            flash("تم تأكيد الدفع وإضافة 30 يوماً للاشتراك.")
        else:
            con.execute("UPDATE payments SET status='rejected' WHERE id=?", (payment_id,))
            flash("تم رفض طلب الدفع.")
    return redirect(url_for("admin"))

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
