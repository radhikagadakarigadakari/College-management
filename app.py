import os, secrets, sqlite3
from functools import wraps
from flask import (Flask, g, render_template, request, redirect,
                   url_for, session, flash, abort)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(app.root_path, "db.sqlite")
DEPTS = ["BCA", "BBA", "BCom", "BA", "BSc"]
SEMS = list(range(1, 7))
PER_PAGE = 8


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    with app.app_context():
        c = db()
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS students(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usn TEXT UNIQUE NOT NULL COLLATE NOCASE, name TEXT NOT NULL,
            department TEXT NOT NULL, semester INTEGER NOT NULL,
            email TEXT, phone TEXT);
        """)
        if not c.execute("SELECT 1 FROM users").fetchone():   # first run only
            for user, pwd, role in [("admin", "admin123", "admin"),
                                    ("student", "student123", "student")]:
                c.execute("INSERT INTO users VALUES(?,?,?)",
                          (user, generate_password_hash(pwd), role))
            names = ["Aarav", "Diya", "Kiran", "Sneha", "Rahul", "Pooja",
                     "Vikas", "Ananya", "Suresh", "Megha", "Arjun", "Kavya"]
            for i, n in enumerate(names):
                c.execute("INSERT INTO students(usn,name,department,semester,email,phone) "
                          "VALUES(?,?,?,?,?,?)",
                          (f"STU{i+1:03}", n, DEPTS[i % 5], SEMS[i % 6],
                           f"{n.lower()}@example.com", ""))
        c.commit()


def login_required(admin=False):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if "user" not in session:
                return redirect(url_for("login"))
            if admin and session.get("role") != "admin":
                abort(403)
            return f(*args, **kwargs)
        return wrapper
    return decorator


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("csrf")
        if not token or request.form.get("csrf") != token:
            abort(400)


@app.context_processor
def inject_globals():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return dict(csrf=session["csrf"], DEPTS=DEPTS, SEMS=SEMS)


@app.route("/")
def root():
    return redirect(url_for("home" if "user" in session else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = db().execute("SELECT * FROM users WHERE username=?",
                           (request.form.get("username", ""),)).fetchone()
        if row and check_password_hash(row["password"], request.form.get("password", "")):
            session.clear()
            session.update(user=row["username"], role=row["role"])
            return redirect(url_for("home"))
        flash("Wrong username or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/home")
@login_required()
def home():
    return render_template("home.html")


@app.route("/dashboard")
@login_required()
def dashboard():
    c = db()
    rows = c.execute("SELECT department d, semester s, COUNT(*) n "
                     "FROM students GROUP BY d, s").fetchall()
    grid = {d: {s: 0 for s in SEMS} for d in DEPTS}
    for r in rows:
        grid[r["d"]][r["s"]] = r["n"]
    by_dept = [sum(grid[d].values()) for d in DEPTS]
    by_sem = [sum(grid[d][s] for d in DEPTS) for s in SEMS]
    return render_template("dashboard.html", grid=grid, by_dept=by_dept,
                           by_sem=by_sem, total=sum(by_dept))


@app.route("/students")
@login_required()
def view():
    q = request.args.get("q", "").strip()
    dept = request.args.get("dept", "")
    sem = request.args.get("sem", type=int)
    where, args = ["1=1"], []
    if q:
        where.append("(name LIKE ? OR usn LIKE ?)")
        args += [f"%{q}%"] * 2
    if dept in DEPTS:
        where.append("department=?")
        args.append(dept)
    if sem in SEMS:
        where.append("semester=?")
        args.append(sem)
    clause = " AND ".join(where)
    count = db().execute(f"SELECT COUNT(*) FROM students WHERE {clause}", args).fetchone()[0]
    pages = max(1, -(-count // PER_PAGE))
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    students = db().execute(
        f"SELECT * FROM students WHERE {clause} ORDER BY usn LIMIT ? OFFSET ?",
        args + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
    return render_template("view.html", students=students, q=q, dept=dept,
                           sem=sem, page=page, pages=pages, count=count)


def save_student(sid=None):
    f = {k: request.form.get(k, "").strip()
         for k in ("usn", "name", "department", "semester", "email", "phone")}
    if (not f["usn"] or not f["name"] or f["department"] not in DEPTS
            or f["semester"] not in [str(s) for s in SEMS]):
        flash("Enter a USN, name, department and semester.", "danger")
        return False
    values = [f["usn"].upper(), f["name"], f["department"],
              int(f["semester"]), f["email"], f["phone"]]
    try:
        if sid is None:
            db().execute("INSERT INTO students(usn,name,department,semester,email,phone) "
                         "VALUES(?,?,?,?,?,?)", values)
        else:
            db().execute("UPDATE students SET usn=?,name=?,department=?,semester=?,"
                         "email=?,phone=? WHERE id=?", values + [sid])
        db().commit()
    except sqlite3.IntegrityError:
        flash("That USN already belongs to another student.", "danger")
        return False
    flash("Student saved.", "success")
    return True


def get_student(sid):
    row = db().execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone()
    if row is None:
        abort(404)
    return row


@app.route("/add", methods=["GET", "POST"])
@login_required(admin=True)
def add():
    if request.method == "POST" and save_student():
        return redirect(url_for("view"))
    return render_template("add.html", s=request.form)


@app.route("/update/<int:sid>", methods=["GET", "POST"])
@login_required(admin=True)
def update(sid):
    student = get_student(sid)
    if request.method == "POST":
        if save_student(sid):
            return redirect(url_for("view"))
        student = request.form
    return render_template("update.html", s=student)


@app.route("/delete/<int:sid>", methods=["GET", "POST"])
@login_required(admin=True)
def delete(sid):
    student = get_student(sid)
    if request.method == "POST":
        db().execute("DELETE FROM students WHERE id=?", (sid,))
        db().commit()
        flash("Student deleted.", "success")
        return redirect(url_for("view"))
    return render_template("delete.html", s=student)


init_db()

if __name__ == "__main__":
    app.run(debug=False)