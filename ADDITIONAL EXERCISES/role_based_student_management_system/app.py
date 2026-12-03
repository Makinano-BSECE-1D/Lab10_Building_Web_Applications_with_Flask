from flask import Flask, render_template, redirect, url_for, request, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import (LoginManager, UserMixin, login_user, logout_user,
                         login_required, current_user)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-secret-key"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///students.db"

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to continue."


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="viewer")  # admin / viewer


class Student(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        if not email or not password:
            flash("Email and password are required.", "warning")
        elif User.query.filter_by(email=email).first():
            flash("That email is already registered.", "warning")
        else:
            # Everyone who self-registers is a viewer; admins are set in the database
            user = User(email=email, role="viewer",
                        password_hash=generate_password_hash(password))
            db.session.add(user)
            db.session.commit()
            flash("Registration successful. Please log in.", "success")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password_hash, request.form["password"]):
            login_user(user)
            flash(f"Logged in as {user.email} ({user.role}).", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "danger")
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    students = Student.query.order_by(Student.full_name).all()
    return render_template("dashboard.html", students=students)


@app.route("/add", methods=["POST"])
@login_required
def add_student():
    if current_user.role != "admin":
        flash("Permission denied: only admins can add students.", "danger")
        return redirect(url_for("dashboard"))
    name = request.form["full_name"].strip()
    email = request.form["email"].strip()
    if not name or not email:
        flash("Full name and email are required.", "warning")
    else:
        db.session.add(Student(full_name=name, email=email))
        db.session.commit()
        flash(f"Student '{name}' added.", "success")
    return redirect(url_for("dashboard"))


@app.route("/delete/<int:student_id>", methods=["POST"])
@login_required
def delete_student(student_id):
    if current_user.role != "admin":
        flash("Permission denied: only admins can delete students.", "danger")
        return redirect(url_for("dashboard"))
    student = db.session.get(Student, student_id)
    if student:
        db.session.delete(student)
        db.session.commit()
        flash("Student deleted.", "success")
    else:
        flash("Student not found.", "warning")
    return redirect(url_for("dashboard"))


def seed():
    """Create tables and two demo accounts (one admin, one viewer)."""
    db.create_all()
    if not User.query.first():
        db.session.add(User(email="admin@example.com", role="admin",
                            password_hash=generate_password_hash("admin123")))
        db.session.add(User(email="viewer@example.com", role="viewer",
                            password_hash=generate_password_hash("viewer123")))
        db.session.commit()


if __name__ == "__main__":
    with app.app_context():
        seed()
    app.run(debug=True)