from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
from pathlib import Path

app = Flask(__name__)
app.secret_key = "change-this-secret-key-before-deployment"
DB_PATH = Path(__file__).with_name("tracker.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with get_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin','faculty','student'))
        );
        CREATE TABLE IF NOT EXISTS subjects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            code TEXT NOT NULL UNIQUE,
            faculty_id INTEGER,
            FOREIGN KEY(faculty_id) REFERENCES users(id) ON DELETE SET NULL
        );
        CREATE TABLE IF NOT EXISTS marks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            subject_id INTEGER NOT NULL,
            internal REAL NOT NULL DEFAULT 0,
            assignment REAL NOT NULL DEFAULT 0,
            exam REAL NOT NULL DEFAULT 0,
            max_marks REAL NOT NULL DEFAULT 100,
            feedback TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(student_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(subject_id) REFERENCES subjects(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS attendance (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            subject_id INTEGER NOT NULL,
            total_classes INTEGER NOT NULL,
            attended_classes INTEGER NOT NULL,
            FOREIGN KEY(student_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(subject_id) REFERENCES subjects(id) ON DELETE CASCADE
        );
        """)

        # Demo accounts are inserted only when the database is first initialized.
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            demo_users = [
                ("Project Admin", "admin@example.com", "admin123", "admin"),
                ("Demo Faculty", "faculty@example.com", "faculty123", "faculty"),
                ("Demo Student", "student@example.com", "student123", "student"),
            ]
            for name, email, password, role in demo_users:
                db.execute(
                    "INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)",
                    (name, email, generate_password_hash(password), role)
                )
            faculty_id = db.execute("SELECT id FROM users WHERE email='faculty@example.com'").fetchone()["id"]
            student_id = db.execute("SELECT id FROM users WHERE email='student@example.com'").fetchone()["id"]
            db.execute("INSERT INTO subjects(name,code,faculty_id) VALUES(?,?,?)",
                       ("Software Engineering", "SE101", faculty_id))
            subject_id = db.execute("SELECT id FROM subjects WHERE code='SE101'").fetchone()["id"]
            db.execute("""INSERT INTO marks(student_id,subject_id,internal,assignment,exam,max_marks,feedback)
                           VALUES(?,?,?,?,?,?,?)""",
                       (student_id, subject_id, 18, 17, 40, 100, "Good progress. Keep practising."))
            db.execute("""INSERT INTO attendance(student_id,subject_id,total_classes,attended_classes)
                           VALUES(?,?,?,?)""", (student_id, subject_id, 40, 36))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if session.get("role") not in roles:
                flash("You do not have permission to access that page.", "error")
                return redirect(url_for("dashboard"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with get_db() as db:
            user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session.update(user_id=user["id"], name=user["name"], role=user["role"])
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    with get_db() as db:
        if session["role"] == "admin":
            stats = {
                "students": db.execute("SELECT COUNT(*) FROM users WHERE role='student'").fetchone()[0],
                "faculty": db.execute("SELECT COUNT(*) FROM users WHERE role='faculty'").fetchone()[0],
                "subjects": db.execute("SELECT COUNT(*) FROM subjects").fetchone()[0],
            }
            return render_template("admin_dashboard.html", stats=stats)
        if session["role"] == "faculty":
            subjects = db.execute("""
                SELECT s.*, u.name AS faculty_name FROM subjects s
                LEFT JOIN users u ON u.id=s.faculty_id ORDER BY s.name
            """).fetchall()
            students = db.execute("SELECT id,name,email FROM users WHERE role='student' ORDER BY name").fetchall()
            return render_template("faculty_dashboard.html", subjects=subjects, students=students)
        rows = db.execute("""
            SELECT s.name AS subject, m.internal, m.assignment, m.exam, m.max_marks,
                   m.feedback, a.total_classes, a.attended_classes
            FROM subjects s
            LEFT JOIN marks m ON m.subject_id=s.id AND m.student_id=?
            LEFT JOIN attendance a ON a.subject_id=s.id AND a.student_id=?
            ORDER BY s.name
        """, (session["user_id"], session["user_id"])).fetchall()
        return render_template("student_dashboard.html", rows=rows)


@app.route("/admin/users", methods=["GET", "POST"])
@role_required("admin")
def manage_users():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        if not name or not email or len(password) < 6 or role not in ("student", "faculty", "admin"):
            flash("Enter all details. Password must be at least 6 characters.", "error")
        else:
            try:
                with get_db() as db:
                    db.execute("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)",
                               (name, email, generate_password_hash(password), role))
                flash("User created successfully.", "success")
            except sqlite3.IntegrityError:
                flash("That email address is already registered.", "error")
        return redirect(url_for("manage_users"))
    with get_db() as db:
        users = db.execute("SELECT id,name,email,role FROM users ORDER BY role,name").fetchall()
    return render_template("users.html", users=users)


@app.route("/admin/subjects", methods=["GET", "POST"])
@role_required("admin")
def manage_subjects():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        code = request.form.get("code", "").strip().upper()
        faculty_id = request.form.get("faculty_id") or None
        try:
            with get_db() as db:
                db.execute("INSERT INTO subjects(name,code,faculty_id) VALUES(?,?,?)", (name, code, faculty_id))
            flash("Subject added.", "success")
        except (sqlite3.IntegrityError, ValueError):
            flash("Could not add subject. Check the subject code and faculty.", "error")
        return redirect(url_for("manage_subjects"))
    with get_db() as db:
        subjects = db.execute("""SELECT s.*,u.name AS faculty_name FROM subjects s
                                 LEFT JOIN users u ON u.id=s.faculty_id ORDER BY s.name""").fetchall()
        faculty = db.execute("SELECT id,name FROM users WHERE role='faculty' ORDER BY name").fetchall()
    return render_template("subjects.html", subjects=subjects, faculty=faculty)


@app.route("/faculty/record", methods=["POST"])
@role_required("faculty", "admin")
def record_progress():
    try:
        student_id = int(request.form["student_id"])
        subject_id = int(request.form["subject_id"])
        internal = float(request.form["internal"])
        assignment = float(request.form["assignment"])
        exam = float(request.form["exam"])
        max_marks = float(request.form["max_marks"])
        total_classes = int(request.form["total_classes"])
        attended_classes = int(request.form["attended_classes"])
        feedback = request.form.get("feedback", "").strip()
        if max_marks <= 0 or min(internal, assignment, exam) < 0 or internal + assignment + exam > max_marks:
            raise ValueError
        if total_classes < 0 or attended_classes < 0 or attended_classes > total_classes:
            raise ValueError
        with get_db() as db:
            db.execute("""INSERT INTO marks(student_id,subject_id,internal,assignment,exam,max_marks,feedback)
                          VALUES(?,?,?,?,?,?,?)""",
                       (student_id, subject_id, internal, assignment, exam, max_marks, feedback))
            db.execute("""INSERT INTO attendance(student_id,subject_id,total_classes,attended_classes)
                          VALUES(?,?,?,?)""", (student_id, subject_id, total_classes, attended_classes))
        flash("Marks, attendance and feedback saved.", "success")
    except (KeyError, ValueError, sqlite3.IntegrityError):
        flash("Please check the entered values. Marks must not exceed maximum marks.", "error")
    return redirect(url_for("dashboard"))


@app.route("/reports")
@role_required("admin", "faculty")
def reports():
    with get_db() as db:
        rows = db.execute("""
            SELECT u.name AS student, s.name AS subject,
                   m.internal, m.assignment, m.exam, m.max_marks, m.feedback,
                   a.total_classes, a.attended_classes
            FROM marks m JOIN users u ON u.id=m.student_id
            JOIN subjects s ON s.id=m.subject_id
            LEFT JOIN attendance a ON a.student_id=m.student_id AND a.subject_id=m.subject_id
            ORDER BY u.name,s.name,m.created_at DESC
        """).fetchall()
    return render_template("reports.html", rows=rows)


@app.errorhandler(404)
def not_found(_):
    return render_template("message.html", heading="Page not found",
                           message="The page you requested does not exist."), 404


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
