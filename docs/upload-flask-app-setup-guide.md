# Secure Architecture Sandbox Testing Environment - Student App Setup

## 🎯 Overview

Use this sandbox to security-test your own **Flask or Django** web app. Your
app runs in an isolated container, where it can be scanned and attacked
safely: a practical example of **application isolation and containment**
supporting **safe execution environments for untrusted code**.

The sandbox detects what kind of app you've uploaded and runs it on
**port 8000** (plus **port 8001** for a separate API). It fixes common
problems automatically and explains anything it can't fix.

## ⚡ Quick Start

1. Copy your project's files **directly** into the `uploads/` folder
2. Build and start your app:

   ```bash
   docker-compose -f docker/docker-compose.yml up -d --build student-uploads
   ```

3. Read the start-up report, then open
   `https://your-codespace-name-8000.app.github.dev`:

   ```bash
   docker logs student_uploads
   ```

After **any** change to `uploads/`, run step 2 again: your files are copied
into the container when it is built, not live-linked.

## 🚀 Set Up Your App

Choose the section that matches your project. Click a heading to expand it.

| Your project has... | App type |
|---------------------|----------|
| One Flask file (`app.py`, `main.py` or `run.py`) | **1. Flask** |
| A Flask website **and** a separate `api.py` server | **2. Flask + API** |
| `manage.py` (made with `django-admin startproject`) | **3. Django** |

<details>
<summary><strong>1. Flask</strong> (single app file)</summary>

### Files

```
uploads/
├── app.py             # Entry point (or main.py / run.py)
├── requirements.txt   # Python dependencies (strongly recommended)
├── templates/         # Optional: HTML templates (lower-case name)
├── static/            # Optional: CSS, JS, images (lower-case name)
└── README.md          # Optional documentation
```

The sandbox looks for your entry point in this order and uses the first one
it finds, so upload only **one** of them:

| Priority | File |
|----------|------|
| 1 | `app.py` |
| 2 | `main.py` |
| 3 | `run.py` |

### Entry point

Your file should:

- Import Flask: `from flask import Flask`
- Create an app instance: `app = Flask(__name__)`
- Include at least one route: `@app.route("/")`
- Run on **port 8000**: `app.run(debug=True, host='0.0.0.0', port=8000)`

```python
from flask import Flask

app = Flask(__name__)

@app.route("/")
def hello_world():
    return "<p>Hello from the Secure Architecture Testing Sandbox!</p>"

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=8000)
```

If your port or host is different (Flask's default is port 5000), or the file
has no `app.run(...)` at all, the sandbox still runs your app on port 8000
and the start-up report tells you what to change.

### `requirements.txt`

- Include Flask with a pinned version, e.g. `Flask==2.3.3`
- Add every other package your code imports, with specific versions
- Save it as plain UTF-8. (`pip freeze > requirements.txt` in Windows
  PowerShell saves UTF-16; the sandbox converts it, but other tools may not)

### Deploy and check

```bash
docker-compose -f docker/docker-compose.yml up -d --build student-uploads
docker logs student_uploads
curl http://localhost:8000
```

You're ready when the logs show `✓ Pre-flight check passed` (or only
**AUTO-FIXED** items) and `curl` returns your page. Next:
[run the security tests](#-security-testing-commands).

</details>

<details>
<summary><strong>2. Flask + API</strong> (website file + <code>api.py</code>)</summary>

### What this is

Some projects split into two Flask servers: a **website** (`main.py` or
`app.py`) that renders pages, and an **API** (`api.py`) that talks to the
database. The website sends requests to the API with `requests.post(...)`.

### Files

```
uploads/
├── main.py            # Website (or app.py / run.py)
├── api.py             # API server: must be named api.py
├── requirements.txt   # ONE file covering both servers
├── userManagement.py  # Shared modules work as normal
├── databaseFiles/     # Include your database file
├── templates/
└── static/
```

### How the sandbox runs them

1. It finds your website file (`app.py` → `main.py` → `run.py`)
2. Because `api.py` is present, it starts **both**:

   | Port | Server | Your code should say |
   |------|--------|----------------------|
   | **8000** | Website | `app.run(debug=True, host='0.0.0.0', port=8000)` |
   | **8001** | `api.py` | `api.run(debug=True, host='0.0.0.0', port=8001)` |

3. If either one fails to start, both stop and the logs explain why. If one
   crashes after running for a while, Docker restarts both together
4. The healthcheck only reports **healthy** when both ports answer

Both servers run in the same container and share the same folder, so
`import api`, shared modules and the SQLite database file all work as they
did in your own Codespace.

### What to edit (recommended)

Projects written in your own Codespace usually use other ports and call the
API through the Codespace's public address. The sandbox works around both
automatically: it moves the servers to ports 8000/8001 and redirects those
API requests to `localhost:8001`. These edits are still recommended, so your
code says what actually runs and the warnings go away:

| What | Before (typical) | After |
|------|------------------|-------|
| Website port | `app.run(debug=True, host="0.0.0.0", port=5000)` | `app.run(debug=True, host="0.0.0.0", port=8000)` |
| API port | `api.run(debug=True, host="0.0.0.0", port=3000)` | `api.run(debug=True, host="0.0.0.0", port=8001)` |
| API URLs in the website | `"https://your-codespace-3000.app.github.dev/get_engineer"` | `"http://localhost:8001/get_engineer"` |
| Other localhost URLs | `"http://localhost:3000/engineer_add"` | `"http://localhost:8001/engineer_add"` |
| Host | missing or `host="127.0.0.1"` | `host="0.0.0.0"` |

**Why `localhost:8001` and not the Codespace URL?** The website and API run
in the same container, so the website reaches the API directly on
`localhost`. A `*.app.github.dev` address points at *your* Codespace, which
the sandbox cannot reach (and which may not even be running).

> **Tip:** Put the API address in one variable at the top of your website file
> (e.g. `API_URL = "http://localhost:8001"`) and build each request from it
> (`f"{API_URL}/get_engineer"`). Then there is only one line to change.

### Browser JavaScript that calls the API

Skip this if all your API calls are made by Python (`requests.post` in your
website file). That is the usual case.

`localhost:8001` works for **Python**, because Python runs inside the
container next to the API. **JavaScript** in `static/js/` is different: it is
downloaded to the user's computer and runs in their browser, so `localhost`
means *their own laptop*. A `fetch("http://localhost:8001/...")` in browser
code fails in Codespaces. Pointing it at
`https://your-codespace-name-8001.app.github.dev` doesn't help either:
Codespaces requires a GitHub sign-in on that address, and the sign-in blocks
requests coming from your website's page.

**Fix: route browser requests through your website (a proxy route).** The
browser only ever talks to your website on port 8000, using a relative path
like `/api/get_engineer`. A route in your website file forwards each request
to the API on `localhost:8001`. This works the same on a laptop, in Codespaces
and in the sandbox. Many real apps are built this way too: the API is never
exposed to browsers directly.

Add to your website file (`main.py` / `app.py`):

```python
import requests
from flask import Response, request, session

API_URL = "http://localhost:8001"
API_HEADERS = {"Authorisation": "your-api-key"}  # stays on the server
ALLOWED_API_ROUTES = {"get_engineer", "view_diary"}  # only what JS needs


@app.route("/api/<route>", methods=["GET", "POST"])
def api_proxy(route):
    """Forward browser requests to the API so JS never needs port 8001."""
    if route not in ALLOWED_API_ROUTES:
        return {"error": "Not found"}, 404
    if "user" not in session:
        return {"error": "Login required"}, 401
    upstream = requests.request(
        request.method,
        f"{API_URL}/{route}",
        params=request.args,
        data=request.get_data(),
        headers={
            **API_HEADERS,
            "Content-Type": request.content_type or "application/json",
        },
        timeout=5,
    )
    return Response(
        upstream.content,
        status=upstream.status_code,
        content_type=upstream.headers.get("Content-Type"),
    )
```

Then call it from your JavaScript with a relative path. If your app uses
Flask-WTF `CSRFProtect`, send the CSRF token in a header:

```html
<!-- in layout.html <head> -->
<meta name="csrf-token" content="{{ csrf_token() }}">
```

```javascript
// static/js/app.js
const token = document.querySelector('meta[name="csrf-token"]').content;

const response = await fetch("/api/get_engineer", {
  method: "POST",
  headers: { "Content-Type": "application/json", "X-CSRFToken": token },
  body: JSON.stringify({ name: "alice", password: "..." }),
});
const data = await response.json();
```

**Why this is also more secure:**

- **The API key never reaches the browser.** The proxy adds it on the
  server, so a user can't copy it out of your JavaScript or DevTools
- **Allowlist:** browsers can only reach the API routes you list. Sensitive
  routes such as a delete route stay server-only
- **Login check:** requests must come from a logged-in session, and CSRF
  protection still applies to them
- **No CORS needed:** the browser only talks to its own website, so the API
  doesn't need `CORS(api)`, which allows any website to call it

> **Security testing tip:** the proxy is now part of your attack surface.
> Check that it can't be used to reach routes outside the allowlist, and
> that a logged-out user gets `401`.

### Deploy and check

```bash
docker-compose -f docker/docker-compose.yml up -d --build student-uploads
docker logs student_uploads
curl http://localhost:8000        # website
curl -i http://localhost:8001/    # API: a 404 on "/" is normal for an API
```

You're ready when the logs show both `Detected entry point` and
`Detected API server`, and both ports answer. Next:
[run the security tests](#-security-testing-commands) on **both** ports.
The API is a separate attack surface that attackers can call directly.

</details>

<details>
<summary><strong>3. Django</strong> (<code>manage.py</code> project)</summary>

### Files

Upload the project as `django-admin startproject` creates it, with
`manage.py` directly in `uploads/` (and no `app.py`, `main.py` or `run.py`):

```
uploads/
├── manage.py
├── requirements.txt     # e.g.  Django>=4.2,<5.0
├── mysite/              # any name: settings are found from manage.py
│   ├── __init__.py
│   ├── settings.py
│   ├── urls.py
│   └── wsgi.py
└── myapp/
    ├── __init__.py
    ├── views.py
    ├── urls.py
    └── models.py
```

### How the sandbox runs Django

1. Reads your settings module from `manage.py` (e.g. `mysite.settings`), so
   **any project name works**
2. Adds sandbox-only settings on top of yours, **without editing your
   files**:
   - `ALLOWED_HOSTS = ['*']`, so requests through the Codespace address
     aren't rejected with `400 Bad Request`
   - `CSRF_TRUSTED_ORIGINS` for `https://*.app.github.dev`, so form posts
     don't fail with `CSRF verification failed`
3. Runs `python manage.py migrate`, so the database tables exist
4. Starts `python manage.py runserver 0.0.0.0:8000`

The start-up logs confirm each step:

```
[sandbox:django] using your settings 'mysite.settings' plus sandbox overrides: ALLOWED_HOSTS=['*'], CSRF_TRUSTED_ORIGINS for Codespaces
[sandbox:django] auto-fixed: ran 'manage.py migrate' (database tables are ready)
```

> **Security note:** `ALLOWED_HOSTS = ['*']` is only safe in this sandbox.
> A real deployment should list its own domain names, and your own settings
> file should keep doing so.

### Deploy and check

```bash
# Build and start (migrations run automatically)
docker-compose -f docker/docker-compose.yml up -d --build student-uploads
docker logs student_uploads
curl http://localhost:8000

# (Optional) Create a Django superuser
docker exec -it student_uploads python manage.py createsuperuser
```

> **Note:** The SQLite database lives inside the container. Every `--build`
> replaces the container, so data added while testing (including any
> superuser) is lost unless your `db.sqlite3` file is in `uploads/`.

### Django troubleshooting

```bash
# Verify Django settings load (with the same sandbox overrides)
docker exec -e DJANGO_SETTINGS_MODULE=sandbox_settings \
    -e PYTHONPATH=/tmp/sandbox_django:/app student_uploads python manage.py check
```

Next: [run the security tests](#-security-testing-commands).

</details>

### Port summary

| Port | Used by |
|------|---------|
| **8000** | Your main app (Flask or Django) |
| **8001** | Your `api.py`, if you have one |
| 3000, 5000, 8080, 9090 | Other sandbox containers: **do not use** |

## 🩹 What the Sandbox Fixes for You

Student apps often work in their own Codespace but trip over small things
in a new environment. The sandbox is built to **never fail silently**:

- **Fixed automatically:** your app runs anyway. The fix is listed in
  `docker logs student_uploads` so you can make it permanent in your code.
- **Needs your edit:** your app can't run correctly until you change it. The
  logs say exactly what to change, in which file and on which line.

The image build itself never fails because of your files.

### Fixed automatically

| Problem | What the sandbox does | Permanent fix |
|---------|-----------------------|---------------|
| Files left inside a `.zip` or one sub-folder | Extracts / moves them up | Put files directly in `uploads/` |
| `venv/` or `.venv/` folder uploaded | Deletes it from the container | Don't upload virtual environments |
| `Templates/` or `Static/` with a capital letter | Renames to `templates/` / `static/` | Use lower-case folder names |
| No `requirements.txt`, or packages missing from it | Installs what your code imports | List every package in `requirements.txt` |
| `requirements.txt` saved as UTF-16 (Windows) | Converts it | Save as UTF-8 |
| Windows-only packages (`pywin32`, ...) | Skips them | Remove them from `requirements.txt` |
| A pinned version that won't install | Installs the latest version instead | Update the version |
| Old Flask + new Werkzeug (`cannot import name 'url_quote'`) | Installs `Werkzeug<3` | Add `Werkzeug<3`, or upgrade Flask |
| Entry point named e.g. `server.py` | Runs it if it's the only file creating a Flask app | Rename it `app.py` |
| Wrong port (e.g. 5000) or host (`127.0.0.1`, missing) | Runs on `0.0.0.0:8000` (`api.py`: 8001) | `app.run(host='0.0.0.0', port=8000)` |
| No `app.run(...)` in the file | Starts your Flask app itself | Add `app.run(...)` under `if __name__ == '__main__':` |
| Website calls the API at a Codespace URL or old port | Redirects the request to `localhost:8001` | Use `http://localhost:8001/...` |
| Django: any project name, `ALLOWED_HOSTS`, CSRF in Codespaces, tables not created | Uses your settings plus sandbox overrides; runs `migrate` | See **3. Django** above |

### Needs your edit

When the app can't start, the container **stays up** and the logs end with a
box explaining the problem, instead of restarting over and over:

```
======================================================================
 app.py FAILED TO START
======================================================================
 Problem: Absolute path from your own computer/Codespace: /workspaces/MyRepo/config.json
 Fix:     Put config.json in uploads/ and open it with a relative path, e.g. 'config.json'.
 Then rebuild:
    docker-compose -f docker/docker-compose.yml up -d --build student-uploads
======================================================================
```

| Problem | Typical error | Fix |
|---------|---------------|-----|
| Syntax error | `SyntaxError: invalid syntax` | Fix the line shown. Run the file in your own Codespace first |
| Absolute path from your machine | `FileNotFoundError: '/workspaces/MyRepo/...'` or `'C:\\Users\\...'` | Put the file in `uploads/` and use a relative path |
| Windows backslash path | `'databaseFiles\\database.db'` | Use forward slashes: `'databaseFiles/database.db'` |
| Template name's case doesn't match the file | `TemplateNotFound: Index.html` | Match the file name exactly (`index.html`) |
| Database file missing / no tables | `sqlite3.OperationalError: no such table` | Include your `.db` file, or create tables at start-up |
| Environment variable not set | `KeyError: 'SECRET_KEY'` | Use `os.environ.get('NAME', 'default')` |
| Package name unknown to pip | `ModuleNotFoundError` after build | Add the correct pip package name to `requirements.txt` |
| Out of memory | Exit status 137 | The limit is 512 MB. Avoid loading large files or models at start-up |
| FastAPI / Streamlit app | Pre-flight report says so | This sandbox runs Flask and Django apps only |

### The pre-flight report

Each time the container starts, it reads (but does not run) your Python
files and reports what it fixed and what you should edit, with file names
and line numbers. View it with:

```bash
docker logs student_uploads
```

Example for a Flask + API project uploaded as a zip, still using ports
5000/3000 and a Codespace URL (shortened):

```
======================================================================
 SANDBOX PRE-FLIGHT REPORT
 Sandbox ports: main app (main.py) -> 8000   API (api.py) -> 8001
======================================================================

 Build (installing your app):
   ✓ auto-fixed: extracted project.zip (next time extract it into uploads/)
   ✓ auto-fixed: moved files up out of the 'project-main/' sub-folder

 AUTO-FIXED: 3 item(s). Your app runs anyway; edit these to fix them
 permanently (needed outside the sandbox):

 1. main.py line 406
    Problem: Your main app uses port 5000; the sandbox runs it on 8000.
    Fix:     Change  port=5000  to  port=8000

 2. api.py line 134
    Problem: Your API uses port 3000; the sandbox runs it on 8001.
    Fix:     Change  port=3000  to  port=8001

 3. main.py line 123
    Problem: URL points at a Codespace, which the sandbox can't reach: https://...-3000.app.github.dev/engineer_add (redirected automatically)
    Fix:     Change it to  http://localhost:8001/engineer_add
```

Items under **ACTION NEEDED** (if any) are the ones that will stop your app
working until you edit them. Items under **AUTO-FIXED** are worked around
for you. Once everything is fixed, the report shrinks to:

```
✓ Pre-flight check passed: main app (main.py) -> 8000   API (api.py) -> 8001
```

The check never stops your app from starting, so you also see your app's
own output (and any crash explanation) below the report.

> **Note:** If your app sends its logging to a file (e.g.
> `logging.basicConfig(filename="security_log.log")`), Flask's start-up
> messages go to that file instead of `docker logs`. Use
> `docker exec student_uploads tail security_log.log` to see them.

## 🔒 Security Testing Commands

These commands demonstrate **systematic vulnerability assessment** and
**security management strategies** in containerised environments. Run them
from the project root. All reports are saved in the `reports/` folder.

### Static Analysis (SAST) - **Source Code Analysis**

SAST reads your source files, so give it the `uploads/` folder rather than a
URL. This covers `api.py` and any other modules too.

```bash
python src/analyser/analyse_cli.py uploads/ --tools all --educational --output detailed_sast_student_app.pdf --format pdf --verbose
```

### Dynamic Analysis (DAST) - **Runtime Testing**

```bash
python src/analyser/dast_cli.py http://localhost:8000 --deep-scan --educational --output detailed_dast_student_app.pdf --format pdf --verbose
```

**Flask + API:** scan the API separately as well. It is a separate attack
surface, and attackers can call it directly without going through your
website:

```bash
python src/analyser/dast_cli.py http://localhost:8001 --deep-scan --educational --output detailed_dast_student_api.pdf --format pdf --verbose
```

### Network Analysis - **Systematic Security Evaluation**

```bash
python src/analyser/network_cli.py --monitor-connections --educational --duration 300 --output detailed_network_student_app.pdf --format pdf --verbose
```

### Penetration Testing - **Ethical Hacking and Exploitation Testing**

```bash
python src/analyser/penetration_analyser.py http://localhost:8000 --deep --output detailed_pentest_student_app.pdf

# Flask + API: also test the API directly
python src/analyser/penetration_analyser.py http://localhost:8001 --deep --output detailed_pentest_student_api.pdf
```

## 🔄 Docker Management

### Deploy Your App

```bash
# 1. Build and start the student-uploads container
docker-compose -f docker/docker-compose.yml up -d --build student-uploads

# 2. Check if your app is running
# https://your-codespace-name-8000.app.github.dev
```

> **Important:** Your files are copied into the container image when it is
> built. They are **not** live-mounted. After **any** change to `uploads/`,
> re-run the `--build` command above. A plain `restart` keeps running your old
> code.

### Refresh/Restart Commands

These restart the running containers but do **not** pick up code changes.

```bash
# Restart all Docker services (demonstrates container resilience)
docker-compose -f docker/docker-compose.yml restart

# Stop and restart fresh (clean slate for testing)
docker-compose -f docker/docker-compose.yml down
docker-compose -f docker/docker-compose.yml up -d

# Kill your app and restart (incident response simulation)
docker-compose -f docker/docker-compose.yml restart student-uploads
```

### Understanding Container Lifecycle for Security Testing

The container lifecycle demonstrates key **security testing and evaluation**
principles:

**1. Preparation Phase** (Container Creation)

- **Systematic vulnerability assessment** setup
- **Security configuration and controls** implementation
- **Safe execution environment** preparation

**2. Testing Phase** (Container Execution)

- **Behavioural analysis and threat detection** in isolation
- **Resource limitation and monitoring** during analysis
- **Controlled application testing** without host system risk

**3. Analysis Phase** (Data Collection)

- **Evidence collection** from isolated environment
- **Security findings documentation** with contained logs
- **Risk assessment** based on observed behaviours

**4. Cleanup Phase** (Container Disposal)

- **Secure evidence handling** and report generation
- **Environment reset** for next testing cycle
- **Incident response** preparation if threats detected

## 🌐 Access Your Application

- **Codespaces**: `https://your-codespace-name-8000.app.github.dev`
- **Local test**: `curl http://localhost:8000`
- **API (if `api.py`)**: `https://your-codespace-name-8001.app.github.dev` or
  `curl http://localhost:8001/<route>` (a 404 on `/` is normal for an API with
  no home route)
- **Uploaded files**: the container provides an empty `/app/uploads/` folder,
  but nothing serves it unless your app adds a route for it (port 8080 is
  mapped for the sandbox container but no web server listens on it)

## 🐳 Understanding Our Educational Architecture

### Why Two Containers? Professional Security Testing Design

This sandbox uses a **multi-layer isolation and containerized architecture**
using Codespaces and Docker that mirrors real-world cybersecurity practices.

![Docker/CodesSpaces Topology!](images/secure_architecture_sandbox_network_topology.png "Docker/CodesSpaces Topology")

**Educational Benefits:**

- **Separation of Concerns**: Clear distinction between testing tools and
  targets
- **Professional Realism**: Mirrors penetration testing and incident response
  workflows
- **Safe Experimentation**: **Resource limitation and monitoring** prevents
  system damage
- **Security by Design**: Multiple isolation layers protect both containers and
  host

### Container Security Features

**Industry-Standard Isolation Techniques** applied to the `student-uploads`
container, where your untrusted code runs:

- **Process Isolation**: Each container runs in its own process space
- **Network Segmentation**: Controlled communication between containers on
  `sandbox_network`
- **File System Isolation**: Your code is copied into the image at build time.
  The container has no access to host files (the separate `sandbox` tools
  container does mount the workspace, so it can read your source)
- **Resource Limits**: 512 MB memory, half a CPU and a 200-process limit
  prevent resource abuse
- **Capability Restrictions**: All Linux capabilities are dropped and
  `no-new-privileges` is set, following least privilege principles

## 🐛 Quick Troubleshooting

```bash
# Check if app is running
curl http://localhost:8000

# View container logs: detected entry point, api.py, and pre-flight report
docker logs student_uploads

# Check the API (Flask + API apps)
curl -i http://localhost:8001/

# Restart the student app container
docker-compose -f docker/docker-compose.yml restart student-uploads

# Full rebuild after changing files
docker-compose -f docker/docker-compose.yml up -d --build student-uploads

# Check the port mapping and health status
docker port student_uploads
docker inspect --format '{{.State.Health.Status}}' student_uploads
```
