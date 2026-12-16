#!/usr/bin/env python3
"""Run a student's Flask file with sandbox self-healing.

Behaves like `python <file>` (code under `if __name__ == "__main__"` runs),
plus:
  - app.run(...) is forced onto host 0.0.0.0 and the sandbox port, whatever
    port/host the student wrote (other arguments such as debug are kept)
  - requests to a Codespace URL (*-PORT.app.github.dev) or to the student's
    old localhost ports are redirected to the sandbox ports
  - if the file never calls app.run(), its Flask app is started anyway
  - if the app crashes, a plain-language diagnosis is printed

Usage: run_student_app.py <file.py> <port>
Port map for URL rewriting is read from SANDBOX_PORT_MAP, e.g. "5000:8000,3000:8001".
"""

import os
import re
import runpy
import sys
import traceback

MAIN_PORT, API_PORT = 8000, 8001
# Set from the command line in main(); defaults keep the module importable
# for tests
ENTRY, PORT = "app.py", MAIN_PORT


def log(msg):
    print(f"[sandbox:{os.path.basename(ENTRY)}] {msg}", flush=True)


def port_map():
    mapping = {}
    for pair in os.environ.get("SANDBOX_PORT_MAP", "").split(","):
        if ":" in pair:
            old, new = pair.split(":", 1)
            if old.isdigit() and new.isdigit():
                mapping[int(old)] = int(new)
    return mapping


PORT_MAP = port_map()
HAS_API = os.environ.get("SANDBOX_HAS_API") == "1"
CODESPACE_RE = re.compile(
    r"^(https?)://[a-z0-9-]+?-(\d+)\.app\.github\.dev(?=[/?#]|$)", re.I)
LOCAL_RE = re.compile(
    r"^(https?)://(localhost|127\.0\.0\.1|0\.0\.0\.0):(\d+)(?=[/?#]|$)", re.I)
_rewritten = set()


def rewrite_url(url):
    if not isinstance(url, str):
        return url
    m = CODESPACE_RE.match(url)
    if m:
        old = int(m.group(2))
        default = old if old in (MAIN_PORT, API_PORT) else (
            API_PORT if HAS_API else MAIN_PORT)
        new = PORT_MAP.get(old, default)
    else:
        m = LOCAL_RE.match(url)
        if not m or int(m.group(3)) not in PORT_MAP:
            return url
        new = PORT_MAP[int(m.group(3))]
    old_base, new_base = url[:m.end()], f"http://localhost:{new}"
    if old_base not in _rewritten:
        _rewritten.add(old_base)
        log(f"auto-fixed: redirecting {old_base} -> {new_base} "
            "(edit this URL in your code to fix it permanently)")
    return new_base + url[m.end():]


def patch_requests():
    try:
        import requests.sessions
    except ImportError:
        return
    original = requests.sessions.Session.request

    def request(self, method, url, *args, **kwargs):
        return original(self, method, rewrite_url(url), *args, **kwargs)

    requests.sessions.Session.request = request


def patch_flask():
    try:
        import flask
    except ImportError:
        return
    original = flask.Flask.run
    state = {"started": False, "quiet": False}

    def run(self, host=None, port=None, debug=None, load_dotenv=True, **options):
        state["started"] = True
        if state.get("quiet"):
            pass  # the sandbox started the app itself and already said so
        elif port not in (None, PORT) or host not in (None, "0.0.0.0"):
            log(f"auto-fixed: your code asks for host={host!r} port={port!r}; "
                f"running on 0.0.0.0:{PORT} (the sandbox port)")
        elif port is None or host is None:
            log(f"auto-fixed: no host/port given; running on 0.0.0.0:{PORT}")
        return original(self, host="0.0.0.0", port=PORT, debug=debug,
                        load_dotenv=load_dotenv, **options)

    flask.Flask.run = run
    return state


def find_flask_app(namespace):
    try:
        import flask
    except ImportError:
        return None
    for name in ("app", "application", "api"):
        if isinstance(namespace.get(name), flask.Flask):
            return namespace[name]
    apps = [v for v in namespace.values() if isinstance(v, flask.Flask)]
    if len(apps) == 1:
        return apps[0]
    factory = namespace.get("create_app")
    if callable(factory):
        try:
            candidate = factory()
            if isinstance(candidate, flask.Flask):
                return candidate
        except Exception:
            pass
    return None


# ------------------------------------------------------------ diagnosis
def diagnose(exc):
    """Return (problem, fix) lines for common start-up failures."""
    text = f"{type(exc).__name__}: {exc}"
    if isinstance(exc, ModuleNotFoundError):
        mod = (exc.name or "").split(".")[0]
        if os.path.exists(f"{mod}.py") or os.path.isdir(mod):
            return (f"Python can't import your own module '{mod}'.",
                    f"Check '{mod}' imports correctly (no circular imports, "
                    "no syntax errors).")
        return (f"The package for '{mod}' isn't installed.",
                f"Add it to requirements.txt (the pip name may differ from "
                f"'{mod}'), then rebuild.")
    if isinstance(exc, ImportError) and "werkzeug" in text.lower():
        return ("Your Flask version doesn't work with the installed Werkzeug.",
                "Add 'Werkzeug<3' to requirements.txt, or upgrade Flask.")
    if isinstance(exc, SyntaxError):
        return (f"Syntax error in {exc.filename} line {exc.lineno}.",
                "Fix the syntax error (run the file in your own Codespace to "
                "check).")
    if isinstance(exc, FileNotFoundError):
        path = getattr(exc, "filename", "") or ""
        if "\\" in str(path) or re.match(r"^[A-Za-z]:", str(path)):
            return (f"Windows-style path: {path}",
                    "Use forward slashes, e.g. 'databaseFiles/database.db', "
                    "or os.path.join(...).")
        if str(path).startswith(("/workspaces", "/home", "/Users", "C:")):
            name = os.path.basename(str(path))
            return (f"Absolute path from your own computer/Codespace: {path}",
                    f"Put {name} in uploads/ and open it with a relative "
                    f"path, e.g. '{name}'.")
        return (f"File not found: {path}",
                "Make sure the file is in uploads/ (check the name's upper/"
                "lower case: Linux is case-sensitive).")
    if type(exc).__name__ == "OperationalError":
        if "no such table" in text:
            return ("The database has no such table. The database file may be "
                    "missing, empty, or opened with a wrong path.",
                    "Include your .db file in uploads/, or create the tables "
                    "when the app starts.")
        if "unable to open database" in text:
            return ("SQLite can't open the database file (wrong folder?).",
                    "Check the path is relative to your app folder and the "
                    "folder exists in uploads/.")
    if isinstance(exc, KeyError) and "environ" in "".join(
            traceback.format_tb(exc.__traceback__)):
        return (f"Your code reads an environment variable that isn't set: {exc}",
                "Use os.environ.get('NAME', 'default') or include a .env file "
                "loaded with python-dotenv.")
    if isinstance(exc, OSError) and getattr(exc, "errno", None) == 98:
        return ("The port is already in use.",
                "Make sure only one file starts a server on each port.")
    if type(exc).__name__ == "TemplateNotFound":
        return (f"Template not found: {exc}",
                "Templates must be in 'templates/' and names are case-"
                "sensitive on Linux (Index.html is not index.html).")
    return (text, "Read the traceback above: the last 'File' line in your "
            "code shows where it failed.")


def print_diagnosis(exc):
    traceback.print_exc()
    problem, fix = diagnose(exc)
    bar = "=" * 70
    print(f"\n{bar}\n {os.path.basename(ENTRY)} FAILED TO START\n{bar}")
    print(f" Problem: {problem}")
    print(f" Fix:     {fix}")
    print(" Then rebuild:")
    print("    docker-compose -f docker/docker-compose.yml up -d --build student-uploads")
    print(bar, flush=True)


def main():
    global ENTRY, PORT
    ENTRY, PORT = sys.argv[1], int(sys.argv[2])
    sys.path.insert(0, os.path.dirname(os.path.abspath(ENTRY)))
    patch_requests()
    state = patch_flask()
    try:
        namespace = runpy.run_path(ENTRY, run_name="__main__")
    except SystemExit:
        raise
    except KeyboardInterrupt:
        sys.exit(130)
    except BaseException as exc:
        print_diagnosis(exc)
        sys.exit(1)

    if state and not state["started"]:
        app = find_flask_app(namespace)
        if app is None:
            print_diagnosis(RuntimeError(
                f"{ENTRY} finished without starting a server, and no Flask "
                "app object was found in it"))
            sys.exit(1)
        log("auto-fixed: your file never calls app.run(); starting your "
            f"Flask app on 0.0.0.0:{PORT}")
        state["quiet"] = True
        app.run(debug=os.environ.get("FLASK_DEBUG") == "1")


if __name__ == "__main__":
    main()
