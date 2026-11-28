import os
import json
from datetime import datetime
from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    send_file,
    session,
)

from werkzeug.utils import secure_filename
from PyPDF2 import PdfReader

from auth import init_auth_db, create_user, verify_user

from forensic_analysis.hash_calculation import (
    calculate_hash,
    verify_integrity,
)
from forensic_analysis.file_identification import identify_file
from forensic_analysis.database_analysis import analyze_database
from forensic_analysis.contact_analysis import analyze_contacts
from forensic_analysis.call_log_analysis import analyze_call_logs
from forensic_analysis.messaging_analysis import analyze_messages
from forensic_analysis.messaging_statistics import analyze_messaging_statistics

from machine_learning.artifact_classification import classify_file_information
from forensic_analysis.report_generator import generate_report


# --------------------------------------------------
# Flask application and login configuration
# --------------------------------------------------

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or os.urandom(32)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

init_auth_db()


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return function(*args, **kwargs)

    return wrapper


# --------------------------------------------------
# Project folders and evidence settings
# --------------------------------------------------

UPLOAD_FOLDER = "evidence"
CARVED_FOLDER = "carved_output"
REPORT_FOLDER = "reports"

HASH_DATABASE = os.path.join(REPORT_FOLDER, "original_hashes.json")
CUSTODY_LOG = os.path.join(REPORT_FOLDER, "chain_of_custody.json")

ALLOWED_EXTENSIONS = {
    "jpg", "jpeg", "png", "pdf", "txt",
    "mp3", "wav", "mp4", "mov", "avi",
    "docx", "csv", "vcf", "db", "sqlite",
}


def create_folders():
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(CARVED_FOLDER, exist_ok=True)
    os.makedirs(REPORT_FOLDER, exist_ok=True)


# --------------------------------------------------
# Chain-of-custody logging
# --------------------------------------------------

def log_evidence_activity(action, filename, file_hash=""):
    create_folders()

    entry = {
        "timestamp": datetime.now().astimezone().isoformat(),
        "action": action,
        "filename": filename,
        "sha256": file_hash,
    }

    logs = []

    if os.path.exists(CUSTODY_LOG):
        try:
            with open(CUSTODY_LOG, "r", encoding="utf-8") as file:
                logs = json.load(file)

            if not isinstance(logs, list):
                logs = []

        except (json.JSONDecodeError, OSError):
            logs = []

    logs.append(entry)

    with open(CUSTODY_LOG, "w", encoding="utf-8") as file:
        json.dump(logs, file, indent=4)


# --------------------------------------------------
# Hash database functions
# --------------------------------------------------

def load_original_hashes():
    create_folders()

    if not os.path.exists(HASH_DATABASE):
        return {}

    try:
        with open(HASH_DATABASE, "r", encoding="utf-8") as file:
            return json.load(file)

    except (OSError, json.JSONDecodeError):
        return {}


def save_original_hashes(data):
    create_folders()

    with open(HASH_DATABASE, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)


# --------------------------------------------------
# File identification and classification
# --------------------------------------------------

def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def classify_file(filename):
    extension = os.path.splitext(filename)[1].lower()

    categories = {
        ".jpg": "Image",
        ".jpeg": "Image",
        ".png": "Image",
        ".mp4": "Video",
        ".mov": "Video",
        ".avi": "Video",
        ".mp3": "Audio",
        ".wav": "Audio",
        ".pdf": "Document",
        ".txt": "Document",
        ".docx": "Document",
        ".csv": "Document",
        ".vcf": "Contact",
        ".db": "Database",
        ".sqlite": "Database",
    }

    if filename.lower().startswith(("call_log", "call-log", "sample_call")):
        return "Call Record"

    return categories.get(extension, "Other")


def get_pdf_info(path):
    if not path.lower().endswith(".pdf"):
        return None

    try:
        reader = PdfReader(path)
        metadata = reader.metadata

        return {
            "pages": len(reader.pages),
            "title": metadata.title if metadata else "Not available",
            "author": metadata.author if metadata else "Not available",
            "creator": metadata.creator if metadata else "Not available",
            "producer": metadata.producer if metadata else "Not available",
            "status": (
                "Encrypted PDF" if reader.is_encrypted else "Readable PDF"
            ),
        }

    except Exception as error:
        return {"error": str(error)}


def ml_classify_file(filename, file_size):
    result = classify_file_information(filename, file_size)

    return {
        "category": result["category"],
        "confidence": result["confidence"],
    }


# --------------------------------------------------
# Collect evidence files for the dashboard and report
# --------------------------------------------------

def collect_evidence():
    create_folders()

    original_hashes = load_original_hashes()
    files = []

    counts = {
        "Image": 0,
        "Video": 0,
        "Audio": 0,
        "Document": 0,
        "Database": 0,
        "Contact": 0,
        "Call Record": 0,
        "Other": 0,
    }

    for filename in sorted(os.listdir(UPLOAD_FOLDER)):
        path = os.path.join(UPLOAD_FOLDER, filename)

        if not os.path.isfile(path):
            continue

        details = os.stat(path)
        category = classify_file(filename)
        counts[category] += 1

        current_hash = calculate_hash(path)

        if filename not in original_hashes:
            original_hashes[filename] = current_hash
            save_original_hashes(original_hashes)

        integrity = verify_integrity(path, original_hashes[filename])

        ml_result = ml_classify_file(filename, details.st_size)

        database_info = None
        if category == "Database":
            database_info = analyze_database(path)

        contact_info = None
        if category == "Contact":
            contact_info = analyze_contacts(path)

        call_log_info = None
        if category == "Call Record":
            call_log_info = analyze_call_logs(path)

        messaging_info = None
        if category == "Database":
            messaging_info = analyze_messages(path)

        messaging_statistics = None
        if category == "Database":
            messaging_statistics = analyze_messaging_statistics(path)

        files.append({
            "name": filename,
            "category": category,
            "actual_file_type": identify_file(path),
            "ml_category": ml_result["category"],
            "ml_confidence": ml_result["confidence"],
            "size": details.st_size,
            "extension": os.path.splitext(filename)[1],
            "created": datetime.fromtimestamp(
                details.st_ctime
            ).strftime("%Y-%m-%d %H:%M:%S"),
            "modified": datetime.fromtimestamp(
                details.st_mtime
            ).strftime("%Y-%m-%d %H:%M:%S"),
            "hash": current_hash,
            "original_hash": original_hashes[filename],
            "integrity_status": integrity["status"],
            "pdf_info": get_pdf_info(path),
            "database_info": database_info,
            "contact_info": contact_info,
            "call_log_info": call_log_info,
            "messaging_info": messaging_info,
            "messaging_statistics": messaging_statistics,
        })

    return files, counts


def collect_carved_files():
    create_folders()
    carved_files = []

    for filename in sorted(os.listdir(CARVED_FOLDER)):
        path = os.path.join(CARVED_FOLDER, filename)

        if not os.path.isfile(path):
            continue

        carved_files.append({
            "name": filename,
            "type": os.path.splitext(filename)[1].replace(".", "").upper(),
            "size": os.path.getsize(path),
        })

    return carved_files


# --------------------------------------------------
# Login, registration, and logout routes
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if "username" in session:
        return redirect(url_for("index"))

    message = ""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if verify_user(username, password):
            session["username"] = username
            return redirect(url_for("index"))

        message = "Invalid username or password."

    return render_template("login.html", message=message)


@app.route("/register", methods=["GET", "POST"])
def register():
    if "username" in session:
        return redirect(url_for("index"))

    message = ""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if password != confirm_password:
            message = "Passwords do not match."
        else:
            success, result_message = create_user(username, password)

            if success:
                return redirect(url_for("login"))

            message = result_message

    return render_template("register.html", message=message)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------
# Main dashboard and evidence upload
# --------------------------------------------------

@app.route("/", methods=["GET", "POST"])
@login_required
def index():
    create_folders()

    if request.method == "POST":
        uploaded_file = request.files.get("file")

        if not uploaded_file or not uploaded_file.filename:
            return redirect(url_for("index"))

        filename = secure_filename(uploaded_file.filename)

        if not allowed_file(filename):
            return "File type not allowed", 400

        save_path = os.path.join(UPLOAD_FOLDER, filename)

        if os.path.exists(save_path):
            return "A file with this name already exists.", 409

        uploaded_file.save(save_path)

        original_hashes = load_original_hashes()
        original_hashes[filename] = calculate_hash(save_path)
        save_original_hashes(original_hashes)

        log_evidence_activity(
            "EVIDENCE_UPLOADED",
            filename,
            original_hashes[filename],
        )

        return redirect(url_for("index"))

    files, counts = collect_evidence()
    carved_files = collect_carved_files()

    return render_template(
        "index.html",
        files=files,
        total=len(files),
        counts=counts,
        message="",
        carved_files=carved_files,
    )


# --------------------------------------------------
# Delete evidence
# --------------------------------------------------

@app.route("/delete-evidence/<filename>", methods=["POST"])
@login_required
def delete_evidence(filename):
    filename = secure_filename(filename)
    file_path = os.path.join(UPLOAD_FOLDER, filename)

    if not os.path.isfile(file_path):
        return "File not found", 404

    original_hashes = load_original_hashes()
    evidence_hash = original_hashes.get(filename)

    if not evidence_hash:
        evidence_hash = calculate_hash(file_path)

    os.remove(file_path)

    log_evidence_activity(
        "EVIDENCE_DELETED",
        filename,
        evidence_hash,
    )

    original_hashes.pop(filename, None)
    save_original_hashes(original_hashes)

    return redirect(url_for("index"))


# --------------------------------------------------
# Generate and download PDF report
# --------------------------------------------------

@app.route("/download-report")
@login_required
def download_report():
    create_folders()

    files, counts = collect_evidence()
    carved_files = collect_carved_files()

    report_path = os.path.join(
        REPORT_FOLDER,
        "Mobile_Forensics_Report.pdf",
    )

    generate_report(files, carved_files, report_path)

    return send_file(
        report_path,
        as_attachment=True,
        download_name="Mobile_Forensics_Report.pdf",
    )


# --------------------------------------------------
# File size error handler
# --------------------------------------------------

@app.errorhandler(413)
def file_too_large(error):
    return "File is too large. Maximum upload size is 16 MB.", 413


# --------------------------------------------------
# Start the local Flask application
# --------------------------------------------------

if __name__ == "__main__":
    create_folders()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
    )
