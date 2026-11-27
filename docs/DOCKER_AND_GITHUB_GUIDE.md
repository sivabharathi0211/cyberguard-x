# CYBERGUARD X — Docker Deployment & GitHub Publishing Guide

## 1. Running with Docker Compose (Recommended)

Docker Compose builds both the Go backend (with Nmap pre-installed in Alpine) and the React + Nginx frontend, persisting the SQLite database and generated reports in named Docker volumes.

### Build and Start

```bash
cd cyberguard-x
docker compose up --build -d
```

### Access the Application

- **Frontend SOC UI**: `http://localhost:3000`
- **Backend REST API Health**: `http://localhost:8080/api/health`

### Useful Docker Commands

```bash
# View live logs
docker compose logs -f

# Stop containers (preserves SQLite database volume)
docker compose down

# Stop and wipe volumes (resets demo database)
docker compose down -v
```

> **Security Tip:** Before deploying on a shared network, override `JWT_SECRET` in your shell or `.env`:
> ```bash
> JWT_SECRET="replace-with-strong-random-64-char-secret" docker compose up --build -d
> ```

---

## 2. Publishing to GitHub (With Screenshots)

1. Initialize and verify git status from the project root (`cyberguard-x/`):
   ```bash
   git init
   git status
   ```
2. Verify `.gitignore` excludes `*.db`, `.env`, `node_modules/`, `dist/`, and uploaded artifacts while keeping `docs/screenshots/`, `sample-data/`, and source code.
3. Stage and commit all files:
   ```bash
   git add .
   git commit -m "feat: deliver CYBERGUARD X full-stack cybersecurity MVP"
   ```
4. Create an empty repository on GitHub (e.g., `cyberguard-x`) and push:
   ```bash
   git branch -M main
   git remote add origin https://github.com/<YOUR_USERNAME>/cyberguard-x.git
   git push -u origin main
   ```
5. Open your GitHub repository page — `README.md` will automatically render the embedded screenshots from `docs/screenshots/`.
