"""QuizCore - Daily Quiz & Weekly Leaderboard backend (FastAPI + PyMongo)."""
import hashlib
import hmac
import os
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from pymongo import ASCENDING, MongoClient
from pymongo.collation import Collation
from pymongo.errors import DuplicateKeyError

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
DB_NAME = os.getenv("DB_NAME", "quizcore")
TOKEN_TTL_SECONDS = 12 * 3600
PBKDF2_ITERATIONS = 310_000
GRACE_SECONDS = 5  # network slack when a timed attempt is submitted

_client: Optional[MongoClient] = None


def get_db():
    global _client
    if _client is None:
        _client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=8000)
    return _client[DB_NAME]


CI = Collation(locale="en", strength=2)  # case-insensitive comparison


def find_user(email: str) -> Optional[dict]:
    """Look up a user by email, ignoring upper/lower case and surrounding spaces."""
    return get_db().users.find_one({"email": email.strip()}, collation=CI)


def ensure_indexes():
    db = get_db()
    db.users.create_index("email", unique=True, collation=CI, name="email_ci")
    db.attempts.create_index([("quiz_id", ASCENDING), ("student_email", ASCENDING)], unique=True)
    db.attempts.create_index("student_email")
    db.sessions.create_index("expires_at", expireAfterSeconds=0)


# ----------------------------------------------------------------- security
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iters, salt, digest = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(dk.hex(), digest)
    except Exception:
        return False


def make_token(email: str, role: str) -> str:
    """Random session token; only its SHA-256 hash is stored in MongoDB."""
    token = secrets.token_urlsafe(32)
    get_db().sessions.insert_one({"_id": hashlib.sha256(token.encode()).hexdigest(), "email": email,
                                  "role": role, "expires_at": now() + timedelta(seconds=TOKEN_TTL_SECONDS)})
    return token


def read_token(token: str) -> Optional[dict]:
    s = get_db().sessions.find_one({"_id": hashlib.sha256(token.encode()).hexdigest()})
    if not s or aware(s["expires_at"]) <= now():
        return None
    return {"sub": s["email"], "role": s["role"]}


def current_user(authorization: str = Header(default="")) -> dict:
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Not authenticated")
    data = read_token(authorization[7:])
    if not data:
        raise HTTPException(401, "Session expired. Please sign in again.")
    user = get_db().users.find_one({"email": data["sub"]})
    if not user:
        raise HTTPException(401, "Account no longer exists")
    return user


def require_admin(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "Admin access required")
    return user


def require_student(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "student":
        raise HTTPException(403, "Student access required")
    return user


# ------------------------------------------------------------------ helpers
def default_password(name: str) -> str:
    """First name, lowercase, plus 123 (e.g. 'Chandu Reddy' -> 'chandu123')."""
    first = (name.split() or [""])[0]
    return "".join(ch for ch in first.lower() if ch.isalnum()) + "123"


RC_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no look-alike characters


def new_recovery_code() -> str:
    raw = "".join(secrets.choice(RC_ALPHABET) for _ in range(12))
    return "-".join(raw[i:i + 4] for i in (0, 4, 8))


def norm_code(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())


def now() -> datetime:
    return datetime.now(timezone.utc)


def aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def iso(dt: Optional[datetime]) -> Optional[str]:
    dt = aware(dt)
    return dt.isoformat() if dt else None


def norm_email(e: str) -> str:
    return e.strip().lower()


def norm_text(s) -> str:
    return " ".join(str(s or "").split()).casefold()


def public_question(q: dict) -> dict:
    """Question as shown to a student DURING a quiz: no key, no explanation."""
    return {"id": q["id"], "type": q["type"], "prompt": q["prompt"],
            "options": q.get("options", []), "points": q["points"]}


def admin_question(q: dict) -> dict:
    return dict(q)


def is_correct(q: dict, given) -> bool:
    if given is None or str(given).strip() == "":
        return False
    if q["type"] == "short":
        accepted = [norm_text(a) for a in str(q["answer"]).split("|")]
        return norm_text(given) in accepted
    return norm_text(given) == norm_text(q["answer"])


def grade(quiz: dict, answers: dict) -> dict:
    review, score, total = [], 0, 0
    for q in quiz["questions"]:
        given = answers.get(q["id"])
        ok = is_correct(q, given)
        earned = q["points"] if ok else 0
        score += earned
        total += q["points"]
        review.append({
            "id": q["id"], "type": q["type"], "prompt": q["prompt"], "options": q.get("options", []),
            "points": q["points"], "earned": earned, "given": given if given not in (None, "") else None,
            "correct": ok, "answer": q["answer"], "explanation": q.get("explanation", ""),
        })
    pct = round(score * 100 / total, 1) if total else 0.0
    return {"score": score, "total": total, "pct": pct,
            "passed": pct >= quiz.get("pass_pct", 0), "review": review}


def finalize(attempt: dict, quiz: dict, answers: Optional[dict] = None) -> Optional[dict]:
    """Atomically move an in-progress attempt to submitted. Returns updated attempt or None if already done."""
    result = grade(quiz, answers if answers is not None else attempt.get("answers", {}))
    return get_db().attempts.find_one_and_update(
        {"_id": attempt["_id"], "status": "in_progress"},
        {"$set": {"status": "submitted", "submitted_at": now(),
                  "answers": answers if answers is not None else attempt.get("answers", {}), **result}},
        return_document=True,
    )


def deadline(attempt: dict, quiz: dict) -> float:
    return aware(attempt["started_at"]).timestamp() + quiz["time_limit_min"] * 60


def settle_expired(attempt: dict, quiz: dict) -> dict:
    """If a timed attempt ran out (e.g. browser closed), grade what was saved."""
    if attempt["status"] == "in_progress" and time.time() > deadline(attempt, quiz) + GRACE_SECONDS:
        done = finalize(attempt, quiz)
        return done or get_db().attempts.find_one({"_id": attempt["_id"]})
    return attempt


def settle_all_expired():
    db = get_db()
    quizzes = {}
    for a in db.attempts.find({"status": "in_progress"}):
        quiz = quizzes.get(a["quiz_id"]) or db.quizzes.find_one({"_id": a["quiz_id"]})
        if quiz:
            quizzes[a["quiz_id"]] = quiz
            settle_expired(a, quiz)


def attempt_summary(a: dict) -> dict:
    return {"score": a["score"], "total": a["total"], "pct": a["pct"], "passed": a["passed"],
            "submitted_at": iso(a["submitted_at"])}


# ------------------------------------------------------------------- models
class SignupIn(BaseModel):
    email: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=6, max_length=200)


class LoginIn(BaseModel):
    email: str
    password: str


class QuizIn(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    day_label: str = Field(default="", max_length=60)
    description: str = Field(default="", max_length=1000)
    time_limit_min: int = Field(default=10, ge=1, le=600)
    pass_pct: float = Field(default=50, ge=0, le=100)
    active: bool = True
    show_explanations: bool = True


class QuestionIn(BaseModel):
    type: str = Field(pattern="^(mcq|tf|short)$")
    prompt: str = Field(min_length=1, max_length=2000)
    options: List[str] = []
    points: int = Field(default=1, ge=1, le=1000)
    answer: str = Field(min_length=1, max_length=500)
    explanation: str = Field(default="", max_length=4000)


class StudentIn(BaseModel):
    email: str
    name: str = Field(min_length=1, max_length=100)
    password: str = Field(default="", max_length=200)


class BulkStudentsIn(BaseModel):
    rows: List[dict] = Field(max_length=500)


class BulkQuestionsIn(BaseModel):
    rows: List[dict] = Field(max_length=500)


class PasswordIn(BaseModel):
    password: str = Field(default="", max_length=200)  # blank = first name + 123


class ResetCodeIn(BaseModel):
    email: str = Field(min_length=1, max_length=200)
    code: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=6, max_length=200)


class ChangePwIn(BaseModel):
    current: str = Field(max_length=200)
    password: str = Field(min_length=6, max_length=200)


class ConfirmPwIn(BaseModel):
    password: str = Field(max_length=200)


class ForgotIn(BaseModel):
    email: str = Field(min_length=1, max_length=200)


class AnswersIn(BaseModel):
    answers: dict = {}


def clean_question(q: QuestionIn) -> dict:
    d = q.model_dump()
    d["prompt"] = d["prompt"].strip()
    d["answer"] = d["answer"].strip()
    if d["type"] == "tf":
        d["options"] = ["True", "False"]
        if norm_text(d["answer"]) not in ("true", "false"):
            raise HTTPException(400, "True/False answer must be True or False")
        d["answer"] = d["answer"].capitalize()
    elif d["type"] == "mcq":
        opts = [o.strip() for o in d["options"] if o.strip()]
        if len(opts) < 2:
            raise HTTPException(400, "Multiple choice needs at least 2 options")
        if len({norm_text(o) for o in opts}) != len(opts):
            raise HTTPException(400, "Options must be unique")
        match = next((o for o in opts if norm_text(o) == norm_text(d["answer"])), None)
        if match is None:
            raise HTTPException(400, "Correct answer must match one of the options")
        d["options"], d["answer"] = opts, match
    else:
        d["options"] = []
    return d


# ---------------------------------------------------------------------- app
app = FastAPI(title="QuizCore")


@app.on_event("startup")
def _startup():
    ensure_indexes()


@app.post("/api/login")
def login(body: LoginIn):
    user = find_user(body.email)
    if not user or not verify_password(body.password, user["password_hash"]):
        raise HTTPException(401, "Invalid email or password")
    return {"token": make_token(user["email"], user["role"]),
            "user": {"email": user["email"], "name": user["name"], "role": user["role"]}}


@app.post("/api/signup")
def signup(body: SignupIn):
    """Self-registration. Always creates a student; a username can only exist once (case-insensitive)."""
    email, name = norm_email(body.email), body.name.strip()
    if not email or not name:
        raise HTTPException(400, "Username and name are required")
    if find_user(email):
        raise HTTPException(409, "An account with this username already exists. Please sign in instead.")
    code = new_recovery_code()
    try:
        get_db().users.insert_one({"email": email, "name": name, "role": "student",
                                   "password_hash": hash_password(body.password),
                                   "recovery_hash": hash_password(norm_code(code)), "created_at": now()})
    except DuplicateKeyError:
        raise HTTPException(409, "An account with this username already exists. Please sign in instead.")
    return {"token": make_token(email, "student"), "recovery_code": code,
            "user": {"email": email, "name": name, "role": "student"}}


@app.post("/api/forgot")
def forgot(body: ForgotIn):
    """Files a password-reset request for an admin to action. It never changes a password itself,
    and always answers the same way so it cannot be used to discover which logins exist."""
    u = find_user(body.email)
    if u and u["role"] == "student":
        get_db().password_requests.update_one({"_id": u["email"]}, {"$set": {"requested_at": now()}}, upsert=True)
    return {"ok": True, "message": "If this username belongs to a student account, an admin has been asked to reset the password."}


@app.post("/api/reset-with-code")
def reset_with_code(body: ResetCodeIn):
    """Student resets a forgotten password with their username + recovery code. The code is single-use:
    a fresh one is returned. 5 wrong tries lock the account's reset for 15 minutes."""
    bad = HTTPException(400, "Invalid username or recovery code")
    db = get_db()
    u = find_user(body.email)
    if not u or u["role"] != "student":
        raise bad
    locked = u.get("rc_locked_until")
    if locked and aware(locked) > now():
        raise HTTPException(429, "Too many wrong attempts. Try again in 15 minutes.")
    if not u.get("recovery_hash") or not verify_password(norm_code(body.code), u["recovery_hash"]):
        fails = u.get("rc_fails", 0) + 1
        upd = {"rc_fails": fails}
        if fails >= 5:
            upd = {"rc_fails": 0, "rc_locked_until": now() + timedelta(minutes=15)}
        db.users.update_one({"_id": u["_id"]}, {"$set": upd})
        raise bad
    code = new_recovery_code()
    db.users.update_one({"_id": u["_id"]},
                        {"$set": {"password_hash": hash_password(body.password),
                                  "recovery_hash": hash_password(norm_code(code)), "rc_fails": 0},
                         "$unset": {"rc_locked_until": ""}})
    db.sessions.delete_many({"email": u["email"]})
    db.password_requests.delete_one({"_id": u["email"]})
    return {"ok": True, "recovery_code": code}


@app.post("/api/me/password")
def change_password(body: ChangePwIn, user: dict = Depends(current_user)):
    if not verify_password(body.current, user["password_hash"]):
        raise HTTPException(400, "Current password is incorrect")
    db = get_db()
    db.users.update_one({"_id": user["_id"]}, {"$set": {"password_hash": hash_password(body.password)}})
    db.sessions.delete_many({"email": user["email"]})  # sign out any other devices
    return {"ok": True, "token": make_token(user["email"], user["role"])}


@app.post("/api/me/recovery-code")
def new_code(body: ConfirmPwIn, user: dict = Depends(require_student)):
    if not verify_password(body.password, user["password_hash"]):
        raise HTTPException(400, "Password is incorrect")
    code = new_recovery_code()
    get_db().users.update_one({"_id": user["_id"]}, {"$set": {"recovery_hash": hash_password(norm_code(code)),
                                                              "rc_fails": 0}, "$unset": {"rc_locked_until": ""}})
    return {"recovery_code": code}


@app.get("/api/me")
def me(user: dict = Depends(current_user)):
    return {"email": user["email"], "name": user["name"], "role": user["role"]}


# --------------------------------------------------------------- admin: quizzes
def admin_quiz_view(q: dict) -> dict:
    return {**{k: q[k] for k in ("title", "day_label", "description", "time_limit_min",
                                 "pass_pct", "active", "show_explanations")},
            "id": q["_id"], "questions": [admin_question(x) for x in q["questions"]]}


@app.get("/api/admin/quizzes")
def admin_list_quizzes(_: dict = Depends(require_admin)):
    return [admin_quiz_view(q) for q in get_db().quizzes.find().sort("created_at", ASCENDING)]


@app.post("/api/admin/quizzes")
def admin_create_quiz(body: QuizIn, _: dict = Depends(require_admin)):
    doc = {"_id": uuid.uuid4().hex, **body.model_dump(), "questions": [], "created_at": now()}
    get_db().quizzes.insert_one(doc)
    return admin_quiz_view(doc)


@app.put("/api/admin/quizzes/{quiz_id}")
def admin_update_quiz(quiz_id: str, body: QuizIn, _: dict = Depends(require_admin)):
    r = get_db().quizzes.find_one_and_update({"_id": quiz_id}, {"$set": body.model_dump()}, return_document=True)
    if not r:
        raise HTTPException(404, "Quiz not found")
    return admin_quiz_view(r)


@app.delete("/api/admin/quizzes/{quiz_id}")
def admin_delete_quiz(quiz_id: str, _: dict = Depends(require_admin)):
    db = get_db()
    if db.quizzes.delete_one({"_id": quiz_id}).deleted_count == 0:
        raise HTTPException(404, "Quiz not found")
    db.attempts.delete_many({"quiz_id": quiz_id})
    return {"ok": True}


@app.post("/api/admin/quizzes/{quiz_id}/questions")
def admin_add_question(quiz_id: str, body: QuestionIn, _: dict = Depends(require_admin)):
    q = {"id": uuid.uuid4().hex[:12], **clean_question(body)}
    r = get_db().quizzes.find_one_and_update({"_id": quiz_id}, {"$push": {"questions": q}}, return_document=True)
    if not r:
        raise HTTPException(404, "Quiz not found")
    return admin_quiz_view(r)


QTYPES = {"mcq": "mcq", "multiplechoice": "mcq", "tf": "tf", "truefalse": "tf", "short": "short", "shortanswer": "short"}


@app.post("/api/admin/quizzes/{quiz_id}/questions/bulk")
def admin_bulk_questions(quiz_id: str, body: BulkQuestionsIn, _: dict = Depends(require_admin)):
    """Add many questions at once. Row: {type, prompt, options[], answer, points, explanation}."""
    db = get_db()
    if not db.quizzes.find_one({"_id": quiz_id}):
        raise HTTPException(404, "Quiz not found")
    good, skipped = [], []
    for i, r in enumerate(body.rows, 1):
        try:
            key = "".join(ch for ch in str(r.get("type", "")).lower() if ch.isalpha())
            opts = [str(o).strip() for o in (r.get("options") or []) if str(o).strip()]
            ans = str(r.get("answer", "")).strip()
            if key:
                qtype = QTYPES.get(key)
                if not qtype:
                    raise HTTPException(400, "Type must be mcq, tf or short")
            elif len(opts) >= 2:  # no type given: work it out from the data
                qtype = "mcq"
            elif norm_text(ans) in ("true", "false"):
                qtype = "tf"
            else:
                qtype = "short"
            if qtype == "mcq" and not any(norm_text(o) == norm_text(ans) for o in opts):
                if len(ans) == 1 and ans.upper() in "ABCDEF"[:len(opts)]:
                    ans = opts[ord(ans.upper()) - 65]  # answer given as a letter, e.g. B
                elif ans.isdigit() and 1 <= int(ans) <= len(opts):
                    ans = opts[int(ans) - 1]  # answer given as an option number, e.g. 2
            pts = int(float(str(r.get("points") or 1)))
            q = QuestionIn(type=qtype, prompt=str(r.get("prompt", "")), options=opts, points=pts,
                           answer=ans, explanation=str(r.get("explanation", "")))
            good.append({"id": uuid.uuid4().hex[:12], **clean_question(q)})
        except HTTPException as e:
            skipped.append({"row": i, "reason": e.detail})
        except (ValueError, TypeError):
            skipped.append({"row": i, "reason": "Invalid or missing value (question, answer or points)"})
    if good:
        db.quizzes.update_one({"_id": quiz_id}, {"$push": {"questions": {"$each": good}}})
    return {"created": len(good), "skipped": skipped}


@app.put("/api/admin/quizzes/{quiz_id}/questions/{qid}")
def admin_update_question(quiz_id: str, qid: str, body: QuestionIn, _: dict = Depends(require_admin)):
    q = {"id": qid, **clean_question(body)}
    r = get_db().quizzes.find_one_and_update(
        {"_id": quiz_id, "questions.id": qid}, {"$set": {"questions.$": q}}, return_document=True)
    if not r:
        raise HTTPException(404, "Question not found")
    return admin_quiz_view(r)


@app.delete("/api/admin/quizzes/{quiz_id}/questions/{qid}")
def admin_delete_question(quiz_id: str, qid: str, _: dict = Depends(require_admin)):
    r = get_db().quizzes.find_one_and_update(
        {"_id": quiz_id}, {"$pull": {"questions": {"id": qid}}}, return_document=True)
    if not r:
        raise HTTPException(404, "Quiz not found")
    return admin_quiz_view(r)


# --------------------------------------------------------------- admin: students
@app.get("/api/admin/students")
def admin_list_students(_: dict = Depends(require_admin)):
    return [{"email": u["email"], "name": u["name"], "created_at": iso(u.get("created_at"))}
            for u in get_db().users.find({"role": "student"}).sort("name", ASCENDING)]


@app.post("/api/admin/students")
def admin_create_student(body: StudentIn, _: dict = Depends(require_admin)):
    email = norm_email(body.email)
    if not email:
        raise HTTPException(400, "Username cannot be empty")
    password = body.password or default_password(body.name)
    if body.password and len(body.password) < 6:
        raise HTTPException(400, "Password must be at least 6 characters")
    try:
        get_db().users.insert_one({"email": email, "name": body.name.strip(), "role": "student",
                                   "password_hash": hash_password(password), "created_at": now()})
    except DuplicateKeyError:
        raise HTTPException(409, "An account with that email already exists")
    return {"email": email, "name": body.name.strip(), "password": password}


@app.post("/api/admin/students/bulk")
def admin_bulk_students(body: BulkStudentsIn, _: dict = Depends(require_admin)):
    """Create many students at once. Each row: {email, name, password}. Bad rows are skipped with a reason."""
    created, skipped = 0, []
    for i, r in enumerate(body.rows, 1):
        email = norm_email(str(r.get("email", "")))
        name = str(r.get("name", "")).strip()
        password = str(r.get("password", "")) or default_password(name)
        if not email or not name:
            skipped.append({"row": i, "email": email, "reason": "Missing email or name"})
        elif r.get("password") and len(str(r["password"])) < 6:
            skipped.append({"row": i, "email": email, "reason": "Password must be at least 6 characters"})
        elif find_user(email):
            skipped.append({"row": i, "email": email, "reason": "Account already exists"})
        else:
            try:
                get_db().users.insert_one({"email": email, "name": name[:100], "role": "student",
                                           "password_hash": hash_password(password), "created_at": now()})
                created += 1
            except DuplicateKeyError:
                skipped.append({"row": i, "email": email, "reason": "Account already exists"})
    return {"created": created, "skipped": skipped}


@app.post("/api/admin/students/{email:path}/password")
def admin_reset_password(email: str, body: PasswordIn, _: dict = Depends(require_admin)):
    db = get_db()
    u = find_user(email)
    if not u or u["role"] != "student":
        raise HTTPException(404, "Student not found")
    if body.password and len(body.password) < 6:
        raise HTTPException(400, "Password must be at least 6 characters")
    password = body.password or default_password(u["name"])
    db.users.update_one({"_id": u["_id"]}, {"$set": {"password_hash": hash_password(password)}})
    db.sessions.delete_many({"email": u["email"]})  # sign the student out everywhere
    db.password_requests.delete_one({"_id": u["email"]})
    return {"ok": True, "password": password}


@app.get("/api/admin/reset-requests")
def admin_reset_requests(_: dict = Depends(require_admin)):
    db, out = get_db(), []
    for r in db.password_requests.find().sort("requested_at", ASCENDING):
        u = find_user(r["_id"])
        if u and u["role"] == "student":
            out.append({"email": u["email"], "name": u["name"], "requested_at": iso(r["requested_at"])})
        else:
            db.password_requests.delete_one({"_id": r["_id"]})
    return out


@app.delete("/api/admin/reset-requests/{email:path}")
def admin_dismiss_reset(email: str, _: dict = Depends(require_admin)):
    get_db().password_requests.delete_one({"_id": norm_email(email)})
    return {"ok": True}


@app.delete("/api/admin/students/{email:path}")
def admin_delete_student(email: str, _: dict = Depends(require_admin)):
    db, email = get_db(), norm_email(email)
    if db.users.delete_one({"email": email, "role": "student"}).deleted_count == 0:
        raise HTTPException(404, "Student not found")
    db.attempts.delete_many({"student_email": email})
    return {"ok": True}


@app.delete("/api/admin/attempts/{quiz_id}/{email:path}")
def admin_clear_attempt(quiz_id: str, email: str, _: dict = Depends(require_admin)):
    r = get_db().attempts.delete_one({"quiz_id": quiz_id, "student_email": norm_email(email)})
    if r.deleted_count == 0:
        raise HTTPException(404, "No attempt to clear")
    return {"ok": True}


# ------------------------------------------------------------- results / board
def result_view(a: dict, quiz: dict, reveal: bool) -> dict:
    review = []
    for r in a["review"]:
        r = dict(r)
        if not reveal:
            r.pop("explanation", None)
        review.append(r)
    return {"quiz_id": quiz["_id"], "title": quiz["title"], "day_label": quiz.get("day_label", ""),
            "pass_pct": quiz["pass_pct"], "reveal_explanations": reveal,
            **attempt_summary(a), "review": review}


@app.get("/api/admin/attempts/{quiz_id}/{email:path}")
def admin_inspect(quiz_id: str, email: str, _: dict = Depends(require_admin)):
    settle_all_expired()
    db = get_db()
    a = db.attempts.find_one({"quiz_id": quiz_id, "student_email": norm_email(email), "status": "submitted"})
    quiz = db.quizzes.find_one({"_id": quiz_id})
    if not a or not quiz:
        raise HTTPException(404, "No submitted attempt")
    return result_view(a, quiz, True)


@app.get("/api/leaderboard")
def leaderboard(user: dict = Depends(current_user)):
    settle_all_expired()
    db = get_db()
    is_admin = user["role"] == "admin"
    quizzes = list(db.quizzes.find().sort("created_at", ASCENDING))
    by_student = {}
    for a in db.attempts.find({"status": "submitted"}):
        by_student.setdefault(a["student_email"], {})[a["quiz_id"]] = a
    rows = []
    for s in db.users.find({"role": "student"}):
        atts = by_student.get(s["email"], {})
        points = sum(a["score"] for a in atts.values())
        possible = sum(a["total"] for a in atts.values())
        last = max((aware(a["submitted_at"]) for a in atts.values()), default=None)
        me_flag = s["email"] == user["email"]
        quiz_rows = []
        for q in quizzes:
            a = atts.get(q["_id"])
            quiz_rows.append({"quiz_id": q["_id"], "title": q["title"], "day_label": q.get("day_label", ""),
                              "attempted": bool(a), **(attempt_summary(a) if a else {})})
        rows.append({"key": str(s["_id"]), "name": s["name"],
                     "email": s["email"] if (is_admin or me_flag) else None, "is_me": me_flag,
                     "points": points, "possible": possible,
                     "accuracy": round(points * 100 / possible, 1) if possible else 0.0,
                     "completed": len(atts), "last_submitted": iso(last), "quizzes": quiz_rows,
                     "_last": last.timestamp() if last else float("inf")})
    rows.sort(key=lambda r: (-r["points"], -r["accuracy"], r["_last"], r["name"].casefold()))
    for i, r in enumerate(rows, 1):
        r["rank"] = i
        del r["_last"]
    return {"rows": rows, "quiz_count": len(quizzes)}


# ----------------------------------------------------------------- student side
@app.get("/api/quizzes")
def student_quizzes(user: dict = Depends(require_student)):
    db = get_db()
    atts = {}
    for a in db.attempts.find({"student_email": user["email"]}):
        quiz = db.quizzes.find_one({"_id": a["quiz_id"]})
        if quiz:
            a = settle_expired(a, quiz)
        atts[a["quiz_id"]] = a
    out = []
    for q in db.quizzes.find().sort("created_at", ASCENDING):
        a = atts.get(q["_id"])
        if a and a["status"] == "submitted":
            status = "completed"
        elif a:
            status = "in_progress"
        else:
            status = "active" if q["active"] else "closed"
        out.append({"id": q["_id"], "title": q["title"], "day_label": q.get("day_label", ""),
                    "description": q.get("description", ""), "time_limit_min": q["time_limit_min"],
                    "pass_pct": q["pass_pct"], "question_count": len(q["questions"]),
                    "total_points": sum(x["points"] for x in q["questions"]), "status": status,
                    "result": attempt_summary(a) if status == "completed" else None})
    return out


def _run_payload(a: dict, quiz: dict) -> dict:
    return {"quiz_id": quiz["_id"], "title": quiz["title"], "day_label": quiz.get("day_label", ""),
            "remaining_seconds": max(0, int(deadline(a, quiz) - time.time())),
            "answers": a.get("answers", {}),
            "questions": [public_question(q) for q in quiz["questions"]]}


@app.post("/api/quizzes/{quiz_id}/start")
def start_quiz(quiz_id: str, user: dict = Depends(require_student)):
    db = get_db()
    quiz = db.quizzes.find_one({"_id": quiz_id})
    if not quiz:
        raise HTTPException(404, "Quiz not found")
    existing = db.attempts.find_one({"quiz_id": quiz_id, "student_email": user["email"]})
    if existing:
        existing = settle_expired(existing, quiz)
        if existing["status"] == "submitted":
            raise HTTPException(409, "You have already completed this quiz. Reattempts are not allowed.")
        return _run_payload(existing, quiz)  # resume the same single attempt
    if not quiz["active"]:
        raise HTTPException(403, "This quiz is closed by the admin")
    if not quiz["questions"]:
        raise HTTPException(400, "This quiz has no questions yet")
    attempt = {"quiz_id": quiz_id, "student_email": user["email"], "status": "in_progress",
               "started_at": now(), "answers": {}}
    try:
        db.attempts.insert_one(attempt)  # unique (quiz_id, student_email) index enforces one attempt
    except DuplicateKeyError:
        raise HTTPException(409, "An attempt for this quiz already exists")
    return _run_payload(attempt, quiz)


def _clean_answers(quiz: dict, answers: dict) -> dict:
    valid = {q["id"] for q in quiz["questions"]}
    return {k: str(v)[:500] for k, v in answers.items() if k in valid and v is not None and str(v).strip()}


@app.put("/api/quizzes/{quiz_id}/save")
def save_progress(quiz_id: str, body: AnswersIn, user: dict = Depends(require_student)):
    db = get_db()
    quiz = db.quizzes.find_one({"_id": quiz_id})
    a = db.attempts.find_one({"quiz_id": quiz_id, "student_email": user["email"]})
    if not quiz or not a:
        raise HTTPException(404, "No active attempt")
    if a["status"] != "in_progress" or time.time() > deadline(a, quiz) + GRACE_SECONDS:
        raise HTTPException(409, "Attempt is no longer open")
    db.attempts.update_one({"_id": a["_id"], "status": "in_progress"},
                           {"$set": {"answers": _clean_answers(quiz, body.answers)}})
    return {"ok": True}


@app.post("/api/quizzes/{quiz_id}/submit")
def submit_quiz(quiz_id: str, body: AnswersIn, user: dict = Depends(require_student)):
    db = get_db()
    quiz = db.quizzes.find_one({"_id": quiz_id})
    a = db.attempts.find_one({"quiz_id": quiz_id, "student_email": user["email"]})
    if not quiz or not a:
        raise HTTPException(404, "No active attempt")
    if a["status"] == "submitted":
        return result_view(a, quiz, quiz.get("show_explanations", True))
    answers = _clean_answers(quiz, body.answers)
    if time.time() > deadline(a, quiz) + GRACE_SECONDS:
        answers = a.get("answers", {})  # late: only what was autosaved before time ran out
    done = finalize(a, quiz, answers) or db.attempts.find_one({"_id": a["_id"]})
    return result_view(done, quiz, quiz.get("show_explanations", True))


@app.get("/api/quizzes/{quiz_id}/result")
def my_result(quiz_id: str, user: dict = Depends(require_student)):
    db = get_db()
    quiz = db.quizzes.find_one({"_id": quiz_id})
    a = db.attempts.find_one({"quiz_id": quiz_id, "student_email": user["email"]})
    if quiz and a:
        a = settle_expired(a, quiz)
    if not quiz or not a or a["status"] != "submitted":
        raise HTTPException(404, "No completed attempt")
    return result_view(a, quiz, quiz.get("show_explanations", True))


# ------------------------------------------------------------------- frontend
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(os.path.join(BASE_DIR, "static", "index.html"))
