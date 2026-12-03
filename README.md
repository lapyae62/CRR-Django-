# Crime Report & Record System

A full-stack Django + React web application for crime reporting and case management by law enforcement personnel across multiple ranks, with regional tracking, officer assignments, evidence uploads, and two-tier rank/transfer approvals.

## Features

- Session-based authentication with custom user model (`app.Users`) and CSRF protection
- Role-based React dashboards and workflows:
  - **Public:** Crime reporting with validated image/video evidence uploads, About, and Contact/Feedback
  - **Lower-Ranked Officers** (`Constable`, `Sub-Inspector`, `Inspector`): Regional reports, assigned cases, take case, update case & evidence, profile change requests
  - **Higher-Ranked Officers** (`Superintendent`, `Director General`): Assign regional reports to station officers, accept/reject station rank & transfer requests
  - **Admins** (`Admin`): System-wide reports overview, user management (CRUD), final approval & application of rank/region change requests

## Tech Stack

- **Backend:** Python 3.13, Django 5, PostgreSQL (with SQLite fallback when `DB_NAME` is unset or `USE_SQLITE=1`)
- **Frontend:** React 19, React Router 7, Vite 6
- **File Validation:** `python-magic` / `libmagic` + Pillow

## Setup Instructions

### 1. Backend

```bash
pip install -r requirements.txt
# Optional: set DB_NAME, DB_USER, DB_PASSWORD, DB_HOST, DB_PORT in .env for PostgreSQL
python manage.py migrate
python manage.py runserver
```

### 2. Frontend (React + Vite)

```bash
cd frontend
npm install
npm run build   # Builds to frontend/dist/, served directly by Django
# Or for hot-reload development alongside Django on port 8000:
npm run dev
```

### 3. Run Checks & Tests

```bash
python manage.py check --fail-level WARNING
python manage.py test --verbosity 2
```
