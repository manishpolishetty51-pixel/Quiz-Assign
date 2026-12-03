# QuizCore — Daily Quiz & Weekly Leaderboard

FastAPI + PyMongo backend (MongoDB Atlas) with a dark, responsive Tailwind + vanilla JS frontend.

## Setup

1. Create a MongoDB Atlas cluster, a database user, and allow your IP under *Network Access*.
2. Install dependencies (Python 3.9+):
   ```bash
   python -m venv .venv
   .venv\Scripts\activate        # macOS/Linux: source .venv/bin/activate
   pip install -r requirements.txt
   ```
3. Copy `.env.example` to `.env` and fill in `MONGO_URI` and `DB_NAME`.
4. Create the first admin (there is no public sign-up):
   ```bash
   python create_user.py --role admin --email owner@example.com --name "Owner"
   ```
   Students can be created the same way (`--role student`) or by an admin in the portal.
   Use `--update` to reset an existing account's password from the CLI.
5. Run:
   ```bash
   uvicorn main:app --reload
   ```
   Open http://127.0.0.1:8000.

## How it works

- **Auth:** PBKDF2-HMAC-SHA256 password hashes (random salt, 310k iterations); random session tokens stored (hashed) in MongoDB, expiring after 12h. Every request re-checks the user still exists.
- **Admin portal:** Daily Quizzes & Questions (MCQ / True-False / Short answer with `|`-separated alternative answers, case-insensitive), Student Accounts (add / reset password / delete — students only), Weekly Leaderboard with per-student drawers, *Inspect Answers* and *Clear Attempt*.
- **CSV uploads:** students (`email,name,password`; blank password = first name + `123`) and questions per quiz (`type,question,option_a..option_f,answer,points,explanation`), each with a downloadable template.
- **Student portal:** Daily Quizzes (one question at a time, countdown, Prev/Next, jump dropdown, Attempted / Not Attempted counters) and the Weekly Leaderboard.
- **Single attempt:** enforced in the API and by a unique MongoDB index on `attempts(quiz_id, student_email)`. Starting creates the attempt row; a page refresh *resumes* the same attempt with the server-side clock — it never grants a new one. Only an admin's *Clear Attempt* unlocks a quiz.
- **Server-side grading:** answer keys and explanations are never sent while a quiz is active. Answers autosave; on submit or timeout the server grades them, stores a review snapshot, and the leaderboard updates immediately. Attempts abandoned past the time limit are graded from their last autosave.
- **Leaderboard ranking:** total points ↓, then accuracy % (points ÷ points possible on attempted quizzes) ↓, then earliest last-submission time. Students see names only; admins also see emails.
- **Explanations:** shown on a student's scorecard when the quiz's *Show explanations* toggle is on (admins always see them).

## Files

`main.py` API · `create_user.py` account CLI · `static/index.html` frontend · `requirements.txt` · `.env.example`
