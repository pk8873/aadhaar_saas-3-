"""
Aadhaar Service Center Management SaaS
Production-ready Flask application
Deploy to Render with one click using render.yaml
"""
import os
import io
import uuid
import secrets
from datetime import datetime, date, timedelta
from functools import wraps

import bcrypt
from flask import (Flask, render_template, request, redirect, url_for, flash,
                   session, jsonify, send_file, abort)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (LoginManager, UserMixin, login_user, logout_user,
                         login_required, current_user)
from flask_migrate import Migrate
from werkzeug.utils import secure_filename
from werkzeug.exceptions import HTTPException
from sqlalchemy import func, or_
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4

# ----------------- App Configuration -----------------
app = Flask(__name__)

# Default to local SQLite so the app runs anywhere (local, Render, etc.)
# On Render, DATABASE_URL is auto-injected from render.yaml (see PostgreSQL service).
DEFAULT_DB = "sqlite:///" + os.path.join(app.root_path, "instance", "aadhaar.db")
os.makedirs(os.path.join(app.root_path, "instance"), exist_ok=True)
db_url = os.environ.get("DATABASE_URL", "").strip() or DEFAULT_DB
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
# Guard against Render INTERNAL hostnames being used outside Render network
import socket as _s
if db_url.startswith("postgresql://"):
    try:
        _host = db_url.split("@",1)[1].split("/",1)[0].split(":")[0]
        _s.gethostbyname(_host)
    except Exception:
        print(f"[WARN] DB host unreachable ({_host}); falling back to SQLite")
        db_url = DEFAULT_DB

app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10MB
app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "static", "uploads")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

db = SQLAlchemy(app)
migrate = Migrate(app, db)
login_manager = LoginManager(app)
login_manager.login_view = "login"

ALLOWED_EXT = {"png", "jpg", "jpeg", "pdf"}

# ----------------- Models -----------------
class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=True, index=True)
    mobile = db.Column(db.String(15), nullable=True, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    # NOTE: stored per explicit owner request so admin can view operator credentials.
    # In standard practice this would NEVER exist. Kept encrypted via app SECRET in future.
    password_plain = db.Column(db.String(255), nullable=True)
    full_name = db.Column(db.String(120))
    role = db.Column(db.String(20), default="customer", index=True)  # super_admin, branch_admin, operator, customer
    branch_id = db.Column(db.Integer, db.ForeignKey("branches.id"), nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)
    failed_logins = db.Column(db.Integer, default=0)

    def set_password(self, pw):
        self.password_hash = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
        self.password_plain = pw

    def check_password(self, pw):
        try:
            return bcrypt.checkpw(pw.encode(), self.password_hash.encode())
        except Exception:
            return False


class Branch(db.Model):
    __tablename__ = "branches"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    address = db.Column(db.Text)
    city = db.Column(db.String(80))
    phone = db.Column(db.String(20))
    manager_name = db.Column(db.String(120))
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Application(db.Model):
    __tablename__ = "applications"
    id = db.Column(db.Integer, primary_key=True)
    ref_no = db.Column(db.String(40), unique=True, index=True)
    customer_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    branch_id = db.Column(db.Integer, db.ForeignKey("branches.id"))
    service_type = db.Column(db.String(50))  # new, update_mobile, update_address, name_correction, dob_correction, biometric
    full_name = db.Column(db.String(120))
    dob = db.Column(db.Date)
    gender = db.Column(db.String(10))
    address = db.Column(db.Text)
    mobile = db.Column(db.String(15))
    email = db.Column(db.String(120))
    aadhaar_number = db.Column(db.String(20))  # masked when shown
    status = db.Column(db.String(30), default="draft", index=True)  # draft, submitted, in_review, approved, rejected, completed
    operator_notes = db.Column(db.Text)
    acknowledgment_no = db.Column(db.String(60))
    fee = db.Column(db.Float, default=0.0)
    payment_status = db.Column(db.String(20), default="pending")
    assigned_operator_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    customer = db.relationship("User", foreign_keys=[customer_id])
    operator = db.relationship("User", foreign_keys=[assigned_operator_id])
    branch = db.relationship("Branch")


class Document(db.Model):
    __tablename__ = "documents"
    id = db.Column(db.Integer, primary_key=True)
    application_id = db.Column(db.Integer, db.ForeignKey("applications.id"))
    customer_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    doc_type = db.Column(db.String(40))
    file_name = db.Column(db.String(255))
    stored_name = db.Column(db.String(255))
    ocr_text = db.Column(db.Text)
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)


class Appointment(db.Model):
    __tablename__ = "appointments"
    id = db.Column(db.Integer, primary_key=True)
    application_id = db.Column(db.Integer, db.ForeignKey("applications.id"))
    customer_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    branch_id = db.Column(db.Integer, db.ForeignKey("branches.id"))
    appt_date = db.Column(db.Date)
    time_slot = db.Column(db.String(20))
    token_no = db.Column(db.String(20))
    status = db.Column(db.String(20), default="booked")  # booked, completed, cancelled
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    branch = db.relationship("Branch")
    application = db.relationship("Application")


class Payment(db.Model):
    __tablename__ = "payments"
    id = db.Column(db.Integer, primary_key=True)
    application_id = db.Column(db.Integer, db.ForeignKey("applications.id"))
    customer_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    amount = db.Column(db.Float)
    method = db.Column(db.String(20))  # cash, upi, card
    txn_id = db.Column(db.String(80))
    status = db.Column(db.String(20), default="success")
    paid_at = db.Column(db.DateTime, default=datetime.utcnow)


class Notification(db.Model):
    __tablename__ = "notifications"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), index=True)
    title = db.Column(db.String(200))
    body = db.Column(db.Text)
    is_read = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class Ticket(db.Model):
    __tablename__ = "tickets"
    id = db.Column(db.Integer, primary_key=True)
    customer_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    subject = db.Column(db.String(200))
    message = db.Column(db.Text)
    status = db.Column(db.String(20), default="open")
    resolution = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class ActivityLog(db.Model):
    __tablename__ = "activity_logs"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    action = db.Column(db.String(120))
    detail = db.Column(db.Text)
    ip = db.Column(db.String(60))
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class Expense(db.Model):
    __tablename__ = "expenses"
    id = db.Column(db.Integer, primary_key=True)
    branch_id = db.Column(db.Integer, db.ForeignKey("branches.id"))
    category = db.Column(db.String(40))
    amount = db.Column(db.Float)
    note = db.Column(db.String(200))
    spent_on = db.Column(db.Date, default=date.today)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


# ----------------- Helpers -----------------
@login_manager.user_loader
def load_user(uid):
    return db.session.get(User, int(uid))


def log(action, detail=""):
    try:
        uid = current_user.id if current_user.is_authenticated else None
        db.session.add(ActivityLog(user_id=uid, action=action, detail=detail,
                                    ip=request.remote_addr))
        db.session.commit()
    except Exception:
        db.session.rollback()


def notify(user_id, title, body):
    try:
        db.session.add(Notification(user_id=user_id, title=title, body=body))
        db.session.commit()
    except Exception:
        db.session.rollback()


def roles_required(*roles):
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrap(*a, **kw):
            if current_user.role not in roles:
                flash("You don't have permission to access this page.", "error")
                return redirect(url_for("dashboard"))
            return fn(*a, **kw)
        return wrap
    return deco


def allowed_file(name):
    return "." in name and name.rsplit(".", 1)[1].lower() in ALLOWED_EXT


def gen_ref():
    return "ASC" + datetime.utcnow().strftime("%y%m%d") + secrets.token_hex(3).upper()


# ----------------- Error Handling (never crash; show popup) -----------------
@app.errorhandler(Exception)
def handle_any_error(e):
    code = e.code if isinstance(e, HTTPException) else 500
    msg = e.description if isinstance(e, HTTPException) else "An unexpected error occurred. The site is still running."
    if request.path.startswith("/api/"):
        return jsonify(error=str(msg)), code
    try:
        return render_template("error.html", code=code, message=msg), code
    except Exception:
        return f"<script>alert('Error {code}: {msg}');window.history.back();</script>", code


# ----------------- Routes: Public -----------------
@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return render_template("landing.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ident = request.form.get("identifier", "").strip()
        pw = request.form.get("password", "")
        user = User.query.filter(or_(User.username == ident, User.email == ident,
                                      User.mobile == ident)).first()
        if user and user.is_active and user.check_password(pw):
            user.last_login = datetime.utcnow()
            user.failed_logins = 0
            db.session.commit()
            login_user(user, remember=True)
            log("login", f"{user.role}")
            return redirect(url_for("dashboard"))
        if user:
            user.failed_logins = (user.failed_logins or 0) + 1
            db.session.commit()
            log("login_failed", ident)
        flash("Invalid credentials or inactive account.", "error")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        from sqlalchemy.exc import IntegrityError
        u = request.form.get("username", "").strip()
        e = request.form.get("email", "").strip().lower()
        m = request.form.get("mobile", "").strip()
        p = request.form.get("password", "")
        n = request.form.get("full_name", "").strip()
        if not u or not p or len(p) < 6:
            flash("Username and 6+ char password required.", "error")
            return redirect(url_for("register"))
        # Best-effort schema patch in case live DB is older than the model
        try:
            patch_schema()
        except Exception as _ex:
            print("patch_schema during register:", _ex)
        try:
            if User.query.filter_by(username=u).first():
                flash("Username already exists. Pick another username.", "error")
                return redirect(url_for("register"))
            if e and User.query.filter_by(email=e).first():
                flash("Email already registered. Try logging in.", "error")
                return redirect(url_for("register"))
            user = User(username=u, email=(e or None), mobile=(m or None),
                        full_name=n, role="customer")
            user.set_password(p)
            db.session.add(user)
            db.session.commit()
            login_user(user)
            try:
                notify(user.id, "Welcome!", "Your account has been created successfully.")
            except Exception as nex:
                print("notify error (ignored):", nex)
            return redirect(url_for("dashboard"))
        except IntegrityError as ie:
            db.session.rollback()
            msg = str(getattr(ie, "orig", ie)).lower()
            print("Register IntegrityError:", repr(ie))
            if "email" in msg:
                flash("Email already registered.", "error")
            elif "username" in msg:
                flash("Username already exists.", "error")
            elif "mobile" in msg:
                flash("Mobile already registered.", "error")
            else:
                flash("Account could not be created (duplicate value).", "error")
            return redirect(url_for("register"))
        except Exception as ex:
            db.session.rollback()
            print("Register error:", repr(ex))
            # Surface the real reason so the user isn't stuck in a loop
            flash(f"Could not create account: {type(ex).__name__}: {ex}", "error")
            return redirect(url_for("register"))
    return render_template("register.html")


@app.route("/logout")
@login_required
def logout():
    log("logout")
    logout_user()
    return redirect(url_for("index"))


# ----------------- Dashboard router -----------------
@app.route("/dashboard")
@login_required
def dashboard():
    r = current_user.role
    if r == "super_admin": return redirect(url_for("admin_dashboard"))
    if r == "branch_admin": return redirect(url_for("admin_dashboard"))
    if r == "operator": return redirect(url_for("operator_dashboard"))
    return redirect(url_for("customer_dashboard"))


# ----------------- Customer Portal -----------------
@app.route("/customer")
@login_required
def customer_dashboard():
    apps = Application.query.filter_by(customer_id=current_user.id).order_by(Application.created_at.desc()).all()
    notifs = Notification.query.filter_by(user_id=current_user.id).order_by(Notification.created_at.desc()).limit(10).all()
    appts = Appointment.query.filter_by(customer_id=current_user.id).order_by(Appointment.appt_date.desc()).all()
    return render_template("customer/dashboard.html", apps=apps, notifs=notifs, appts=appts)


@app.route("/customer/apply", methods=["GET", "POST"])
@login_required
def apply():
    branches = Branch.query.filter_by(is_active=True).all()
    fees = {"new": 0, "update_mobile": 50, "update_address": 50,
            "name_correction": 100, "dob_correction": 100, "biometric": 100}
    if request.method == "POST":
        st = request.form.get("service_type")
        a = Application(
            ref_no=gen_ref(),
            customer_id=current_user.id,
            branch_id=int(request.form.get("branch_id") or 0) or None,
            service_type=st,
            full_name=request.form.get("full_name"),
            dob=datetime.strptime(request.form["dob"], "%Y-%m-%d").date() if request.form.get("dob") else None,
            gender=request.form.get("gender"),
            address=request.form.get("address"),
            mobile=request.form.get("mobile"),
            email=request.form.get("email"),
            aadhaar_number=request.form.get("aadhaar_number"),
            status="submitted",
            fee=fees.get(st, 0),
        )
        db.session.add(a)
        db.session.commit()
        notify(current_user.id, "Application Submitted", f"Ref: {a.ref_no}")
        log("application_create", a.ref_no)
        flash(f"Application submitted! Ref: {a.ref_no}", "success")
        return redirect(url_for("app_detail", app_id=a.id))
    return render_template("customer/apply.html", branches=branches, fees=fees)


@app.route("/customer/app/<int:app_id>")
@login_required
def app_detail(app_id):
    a = Application.query.get_or_404(app_id)
    if current_user.role == "customer" and a.customer_id != current_user.id:
        abort(403)
    docs = Document.query.filter_by(application_id=app_id).all()
    return render_template("customer/app_detail.html", a=a, docs=docs)


@app.route("/customer/upload/<int:app_id>", methods=["POST"])
@login_required
def upload_doc(app_id):
    a = Application.query.get_or_404(app_id)
    if a.customer_id != current_user.id and current_user.role == "customer":
        abort(403)
    f = request.files.get("file")
    doc_type = request.form.get("doc_type", "other")
    if not f or not allowed_file(f.filename):
        flash("Invalid file. Allowed: png, jpg, jpeg, pdf", "error")
        return redirect(url_for("app_detail", app_id=app_id))
    ext = f.filename.rsplit(".", 1)[1].lower()
    stored = f"{uuid.uuid4().hex}.{ext}"
    f.save(os.path.join(app.config["UPLOAD_FOLDER"], stored))
    d = Document(application_id=app_id, customer_id=a.customer_id,
                 doc_type=doc_type, file_name=secure_filename(f.filename),
                 stored_name=stored, ocr_text="(OCR pending)")
    db.session.add(d)
    db.session.commit()
    flash("Document uploaded.", "success")
    return redirect(url_for("app_detail", app_id=app_id))


@app.route("/customer/appointment/<int:app_id>", methods=["GET", "POST"])
@login_required
def book_appointment(app_id):
    a = Application.query.get_or_404(app_id)
    if a.customer_id != current_user.id:
        abort(403)
    branches = Branch.query.filter_by(is_active=True).all()
    if request.method == "POST":
        appt = Appointment(
            application_id=app_id, customer_id=current_user.id,
            branch_id=int(request.form["branch_id"]),
            appt_date=datetime.strptime(request.form["appt_date"], "%Y-%m-%d").date(),
            time_slot=request.form["time_slot"],
            token_no="T" + secrets.token_hex(2).upper(),
        )
        db.session.add(appt)
        db.session.commit()
        notify(current_user.id, "Appointment Booked", f"Token {appt.token_no} on {appt.appt_date}")
        flash(f"Appointment booked. Token: {appt.token_no}", "success")
        return redirect(url_for("customer_dashboard"))
    return render_template("customer/appointment.html", a=a, branches=branches)


@app.route("/customer/receipt/<int:app_id>")
@login_required
def receipt(app_id):
    a = Application.query.get_or_404(app_id)
    if a.customer_id != current_user.id and current_user.role == "customer":
        abort(403)
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.setFont("Helvetica-Bold", 16)
    c.drawString(50, 800, "Aadhaar Service Center - Receipt")
    c.setFont("Helvetica", 11)
    y = 760
    for label, val in [("Ref No", a.ref_no), ("Name", a.full_name or ""),
                       ("Service", a.service_type), ("Status", a.status),
                       ("Fee", f"Rs. {a.fee}"), ("Date", a.created_at.strftime("%Y-%m-%d %H:%M")),
                       ("Acknowledgment", a.acknowledgment_no or "—")]:
        c.drawString(50, y, f"{label}: {val}")
        y -= 22
    c.showPage(); c.save()
    buf.seek(0)
    return send_file(buf, as_attachment=True, download_name=f"receipt_{a.ref_no}.pdf", mimetype="application/pdf")


@app.route("/customer/tickets", methods=["GET", "POST"])
@login_required
def tickets():
    if request.method == "POST":
        t = Ticket(customer_id=current_user.id,
                   subject=request.form["subject"], message=request.form["message"])
        db.session.add(t); db.session.commit()
        flash("Ticket created.", "success")
    items = Ticket.query.filter_by(customer_id=current_user.id).order_by(Ticket.created_at.desc()).all()
    return render_template("customer/tickets.html", items=items)


@app.route("/notifications")
@login_required
def notifications():
    items = Notification.query.filter_by(user_id=current_user.id).order_by(Notification.created_at.desc()).all()
    for n in items:
        n.is_read = True
    db.session.commit()
    return render_template("notifications.html", items=items)


# ----------------- Operator Panel -----------------
@app.route("/operator")
@roles_required("operator", "super_admin", "branch_admin")
def operator_dashboard():
    q = Application.query
    if current_user.role == "operator" and current_user.branch_id:
        q = q.filter_by(branch_id=current_user.branch_id)
    pending = q.filter(Application.status.in_(["submitted", "in_review"])).order_by(Application.created_at.desc()).all()
    return render_template("operator/dashboard.html", pending=pending)


@app.route("/operator/app/<int:app_id>", methods=["GET", "POST"])
@roles_required("operator", "super_admin", "branch_admin")
def operator_app(app_id):
    a = Application.query.get_or_404(app_id)
    docs = Document.query.filter_by(application_id=app_id).all()
    if request.method == "POST":
        action = request.form.get("action")
        a.operator_notes = request.form.get("notes", a.operator_notes)
        a.assigned_operator_id = current_user.id
        if action == "approve":
            a.status = "approved"
        elif action == "reject":
            a.status = "rejected"
        elif action == "review":
            a.status = "in_review"
        elif action == "complete":
            a.status = "completed"
            a.acknowledgment_no = request.form.get("acknowledgment_no") or ("ACK" + secrets.token_hex(5).upper())
        db.session.commit()
        notify(a.customer_id, "Status Update", f"{a.ref_no} → {a.status}")
        log("operator_update", f"{a.ref_no}:{a.status}")
        flash("Updated.", "success")
        return redirect(url_for("operator_dashboard"))
    return render_template("operator/app_detail.html", a=a, docs=docs)


# ----------------- Admin Panel -----------------
@app.route("/admin")
@roles_required("super_admin", "branch_admin")
def admin_dashboard():
    stats = {
        "customers": User.query.filter_by(role="customer").count(),
        "operators": User.query.filter_by(role="operator").count(),
        "branches": Branch.query.count(),
        "apps_total": Application.query.count(),
        "apps_pending": Application.query.filter(Application.status.in_(["submitted", "in_review"])).count(),
        "apps_done": Application.query.filter_by(status="completed").count(),
        "revenue": db.session.query(func.coalesce(func.sum(Payment.amount), 0)).scalar() or 0,
    }
    recent = Application.query.order_by(Application.created_at.desc()).limit(10).all()
    return render_template("admin/dashboard.html", stats=stats, recent=recent)


@app.route("/admin/operators", methods=["GET", "POST"])
@roles_required("super_admin", "branch_admin")
def admin_operators():
    branches = Branch.query.all()
    if request.method == "POST":
        u = request.form["username"].strip()
        if User.query.filter_by(username=u).first():
            flash("Username exists.", "error")
        else:
            op = User(username=u, email=request.form.get("email") or None,
                      mobile=request.form.get("mobile") or None,
                      full_name=request.form.get("full_name"),
                      role="operator",
                      branch_id=int(request.form.get("branch_id") or 0) or None)
            op.set_password(request.form["password"])
            db.session.add(op); db.session.commit()
            log("operator_create", u)
            flash(f"Operator {u} created.", "success")
        return redirect(url_for("admin_operators"))
    ops = User.query.filter_by(role="operator").all()
    return render_template("admin/operators.html", ops=ops, branches=branches)


@app.route("/admin/operator/<int:uid>/reset", methods=["POST"])
@roles_required("super_admin")
def admin_reset_pw(uid):
    op = User.query.get_or_404(uid)
    new_pw = request.form.get("new_password") or secrets.token_urlsafe(8)
    op.set_password(new_pw)
    db.session.commit()
    log("password_reset", op.username)
    flash(f"Password for {op.username} reset to: {new_pw}", "success")
    return redirect(url_for("admin_operators"))


@app.route("/admin/operator/<int:uid>/toggle", methods=["POST"])
@roles_required("super_admin")
def admin_toggle_op(uid):
    op = User.query.get_or_404(uid)
    op.is_active = not op.is_active
    db.session.commit()
    flash(f"{op.username} {'activated' if op.is_active else 'suspended'}.", "success")
    return redirect(url_for("admin_operators"))


@app.route("/admin/branches", methods=["GET", "POST"])
@roles_required("super_admin")
def admin_branches():
    if request.method == "POST":
        b = Branch(name=request.form["name"], address=request.form.get("address"),
                   city=request.form.get("city"), phone=request.form.get("phone"),
                   manager_name=request.form.get("manager_name"))
        db.session.add(b); db.session.commit()
        flash("Branch created.", "success")
        return redirect(url_for("admin_branches"))
    branches = Branch.query.all()
    return render_template("admin/branches.html", branches=branches)


@app.route("/admin/customers")
@roles_required("super_admin", "branch_admin")
def admin_customers():
    customers = User.query.filter_by(role="customer").order_by(User.created_at.desc()).all()
    return render_template("admin/customers.html", customers=customers)


@app.route("/admin/applications")
@roles_required("super_admin", "branch_admin")
def admin_applications():
    apps = Application.query.order_by(Application.created_at.desc()).limit(200).all()
    return render_template("admin/applications.html", apps=apps)


@app.route("/admin/revenue", methods=["GET", "POST"])
@roles_required("super_admin", "branch_admin")
def admin_revenue():
    if request.method == "POST":
        e = Expense(branch_id=int(request.form.get("branch_id") or 0) or None,
                    category=request.form["category"], amount=float(request.form["amount"]),
                    note=request.form.get("note"))
        db.session.add(e); db.session.commit()
        flash("Expense recorded.", "success")
        return redirect(url_for("admin_revenue"))
    payments = Payment.query.order_by(Payment.paid_at.desc()).limit(100).all()
    expenses = Expense.query.order_by(Expense.spent_on.desc()).limit(100).all()
    total_rev = db.session.query(func.coalesce(func.sum(Payment.amount), 0)).scalar() or 0
    total_exp = db.session.query(func.coalesce(func.sum(Expense.amount), 0)).scalar() or 0
    branches = Branch.query.all()
    return render_template("admin/revenue.html", payments=payments, expenses=expenses,
                           total_rev=total_rev, total_exp=total_exp, branches=branches)


@app.route("/admin/analytics")
@roles_required("super_admin", "branch_admin")
def admin_analytics():
    # last 30 days customer/app growth
    rows = db.session.query(func.date(Application.created_at), func.count()).group_by(func.date(Application.created_at)).order_by(func.date(Application.created_at).desc()).limit(30).all()
    labels = [str(r[0]) for r in rows][::-1]
    data = [int(r[1]) for r in rows][::-1]
    by_service = db.session.query(Application.service_type, func.count()).group_by(Application.service_type).all()
    return render_template("admin/analytics.html", labels=labels, data=data, by_service=by_service)


@app.route("/admin/logs")
@roles_required("super_admin")
def admin_logs():
    logs = ActivityLog.query.order_by(ActivityLog.created_at.desc()).limit(300).all()
    return render_template("admin/logs.html", logs=logs)


@app.route("/admin/tickets")
@roles_required("super_admin", "branch_admin")
def admin_tickets():
    items = Ticket.query.order_by(Ticket.created_at.desc()).all()
    return render_template("admin/tickets.html", items=items)


@app.route("/admin/ticket/<int:tid>/resolve", methods=["POST"])
@roles_required("super_admin", "branch_admin")
def admin_ticket_resolve(tid):
    t = Ticket.query.get_or_404(tid)
    t.resolution = request.form.get("resolution")
    t.status = "resolved"
    db.session.commit()
    notify(t.customer_id, "Ticket Resolved", t.resolution or "")
    flash("Resolved.", "success")
    return redirect(url_for("admin_tickets"))


# ----------------- Manifest / PWA so user can install as desktop app -----------------
@app.route("/manifest.json")
def manifest():
    return jsonify({
        "name": "Aadhaar Service Center",
        "short_name": "AadhaarSC",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#0f172a",
        "theme_color": "#0ea5e9",
        "icons": [
            {"src": "/static/icon.png", "sizes": "192x192", "type": "image/png"},
            {"src": "/static/icon.png", "sizes": "512x512", "type": "image/png"},
        ],
    })


@app.route("/sw.js")
def sw():
    js = """
    self.addEventListener('install', e => self.skipWaiting());
    self.addEventListener('activate', e => self.clients.claim());
    self.addEventListener('fetch', e => {});
    """
    return js, 200, {"Content-Type": "application/javascript"}


# ----------------- Bootstrap default data -----------------
SQL_TYPE_MAP = {
    "INTEGER": "INTEGER",
    "BIGINT": "BIGINT",
    "SMALLINT": "SMALLINT",
    "VARCHAR": "VARCHAR",
    "TEXT": "TEXT",
    "BOOLEAN": "BOOLEAN",
    "DATETIME": "TIMESTAMP",
    "DATE": "DATE",
    "FLOAT": "DOUBLE PRECISION",
    "NUMERIC": "NUMERIC",
}


def _col_sql_type(col):
    try:
        t = col.type
        name = t.__class__.__name__.upper()
        if name == "STRING" or name == "VARCHAR":
            length = getattr(t, "length", None)
            return f"VARCHAR({length})" if length else "VARCHAR"
        return SQL_TYPE_MAP.get(name, str(t.compile()))
    except Exception:
        return "TEXT"


def patch_schema():
    """Idempotently add any model columns that are missing from existing tables.
    This fixes 500 errors that happen when the live Postgres DB was created with
    an earlier version of a model (e.g. missing users.password_plain)."""
    from sqlalchemy import inspect, text
    insp = inspect(db.engine)
    for mapper in db.Model.registry.mappers:
        table = mapper.local_table
        if table is None:
            continue
        tname = table.name
        if not insp.has_table(tname):
            continue
        existing = {c["name"] for c in insp.get_columns(tname)}
        for col in table.columns:
            if col.name in existing:
                continue
            try:
                sql_type = _col_sql_type(col)
                nullable = "" if col.nullable else " NOT NULL"
                default = ""
                if col.default is not None and getattr(col.default, "is_scalar", False):
                    val = col.default.arg
                    if isinstance(val, bool):
                        default = f" DEFAULT {'TRUE' if val else 'FALSE'}"
                    elif isinstance(val, (int, float)):
                        default = f" DEFAULT {val}"
                    elif isinstance(val, str):
                        default = f" DEFAULT '{val}'"
                stmt = f'ALTER TABLE "{tname}" ADD COLUMN IF NOT EXISTS "{col.name}" {sql_type}{default}{nullable if col.nullable else ""}'
                with db.engine.begin() as conn:
                    conn.execute(text(stmt))
                print(f"[schema patch] added {tname}.{col.name}")
            except Exception as ex:
                print(f"[schema patch] skip {tname}.{col.name}: {ex}")


def bootstrap():
    with app.app_context():
        db.create_all()
        try:
            patch_schema()
        except Exception as ex:
            print("Schema patch warning:", ex)
        if not User.query.filter_by(role="super_admin").first():
            admin = User(username="admin", email="admin@asc.local", full_name="Super Admin", role="super_admin")
            admin.set_password("admin123")
            db.session.add(admin)
        if not Branch.query.first():
            db.session.add(Branch(name="Main Branch", city="HQ", address="Head Office", phone="0000000000", manager_name="Manager"))
        db.session.commit()


with app.app_context():
    try:
        bootstrap()
    except Exception as ex:
        print("Bootstrap warning:", ex)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
