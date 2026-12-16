#!/usr/bin/env python3
"""Pre-flight check for student apps in the student-uploads container.

Reads (never runs) the student's Python files and reports, with file names,
line numbers and exact edits:

  AUTO-FIXED (the sandbox works around these at run time; editing the code
  fixes them permanently):
    - app.run(...) port/host not the sandbox's (8000 main app, 8001 api.py)
    - no app.run(...) call
    - URLs pointing at a Codespace (*.app.github.dev) or an old localhost port

  ACTION NEEDED (the app will probably fail until the student edits it):
    - syntax errors
    - Windows-style or absolute paths from the student's own machine
    - render_template() names that don't match a file (case-sensitive on Linux)
    - frameworks the sandbox doesn't run (FastAPI, Streamlit, Flask-SocketIO)

Also prints the build report from prepare_student_app.py, and writes the
old->new port map used by run_student_app.py to rewrite URLs.

Usage: check_student_app.py <app_dir> <entry_file> [api_file]
           [--build-report FILE] [--port-map-out FILE]
Always exits 0: the launcher still starts the app so students can see logs.
"""

import argparse
import ast
import json
import os
import re
from urllib.parse import urlparse

MAIN_PORT = 8000
API_PORT = 8001
SANDBOX_PORTS = {MAIN_PORT, API_PORT}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0"}
SKIP_DIRS = {
    ".git", "__pycache__", "venv", ".venv", "env", "node_modules",
    "site-packages",
}
CODESPACE_RE = re.compile(r"-(\d+)\.app\.github\.dev$")
WINDOWS_PATH_RE = re.compile(r"^(?:[A-Za-z]:\\|\.?\\?[\w.-]+\\[\w.\\-]+\.\w+$)")
ABS_PATH_RE = re.compile(r"^(?:/workspaces/|/home/|/Users/|[A-Za-z]:[\\/])")


class Report:
    def __init__(self):
        self.auto = []     # (file, line, problem, permanent fix)
        self.action = []   # (file, line, problem, fix)


def parse(path):
    try:
        with open(path, "rb") as f:
            return ast.parse(f.read(), filename=path)
    except SyntaxError as e:
        return e
    except (OSError, ValueError):
        return None


def py_files(app_dir):
    for root, dirs, files in os.walk(app_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            if name.endswith(".py"):
                path = os.path.join(root, name)
                yield path, os.path.relpath(path, app_dir)


def flask_instance_names(tree):
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            func = node.value.func
            fname = (func.attr if isinstance(func, ast.Attribute)
                     else getattr(func, "id", None))
            if fname == "Flask":
                names.update(t.id for t in node.targets
                             if isinstance(t, ast.Name))
    return names


def run_calls(tree, flask_names):
    calls = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "run"):
            continue
        receiver = node.func.value
        kw = {k.arg for k in node.keywords}
        if ((isinstance(receiver, ast.Name) and receiver.id in flask_names)
                or kw & {"port", "host"}):
            calls.append(node)
    return calls


def arg_value(call, name, position, flask_names):
    """(found, node) for a keyword or positional arg of app.run(host, port)."""
    for k in call.keywords:
        if k.arg == name:
            return True, k.value
    receiver = call.func.value
    offset = 0
    if not (isinstance(receiver, ast.Name) and receiver.id in flask_names):
        if call.args and isinstance(call.args[0], ast.Name):
            offset = 1  # socketio.run(app, host, port)
    if len(call.args) > position + offset:
        return True, call.args[position + offset]
    return False, None


def check_run(path, rel, expected_port, role, rep):
    """Check app.run(); return the port the student's code asked for."""
    tree = parse(path)
    if isinstance(tree, SyntaxError):
        rep.action.append((rel, tree.lineno or 0,
                           f"Python syntax error: {tree.msg}",
                           "Fix the syntax error so the file can run."))
        return None
    if tree is None:
        return None
    flask_names = flask_instance_names(tree)
    calls = run_calls(tree, flask_names)
    if not calls:
        rep.auto.append((rel, 0,
                         "No app.run(...) call; the sandbox starts your "
                         f"Flask app on port {expected_port} itself.",
                         "Add at the bottom of the file:\n"
                         "             if __name__ == '__main__':\n"
                         "                 app.run(debug=True, host='0.0.0.0',"
                         f" port={expected_port})"))
        return None

    original = None
    for call in calls:
        line = call.lineno
        found, port = arg_value(call, "port", 1, flask_names)
        if not found:
            original = 5000
            rep.auto.append((rel, line,
                             f"{role} sets no port (Flask default 5000); "
                             f"the sandbox runs it on {expected_port}.",
                             f"Add  port={expected_port}  to run(...)"))
        elif isinstance(port, ast.Constant) and isinstance(port.value, int):
            if port.value != expected_port:
                original = port.value
                rep.auto.append((rel, line,
                                 f"{role} uses port {port.value}; the sandbox "
                                 f"runs it on {expected_port}.",
                                 f"Change  port={port.value}  to  "
                                 f"port={expected_port}"))
        found, host = arg_value(call, "host", 0, flask_names)
        if not found:
            rep.auto.append((rel, line,
                             f"{role} sets no host (only reachable inside "
                             "the container); the sandbox uses '0.0.0.0'.",
                             "Add  host='0.0.0.0'  to run(...)"))
        elif isinstance(host, ast.Constant) and host.value != "0.0.0.0":
            rep.auto.append((rel, line,
                             f"{role} listens on {host.value!r}; the sandbox "
                             "uses '0.0.0.0'.",
                             f"Change  host={host.value!r}  to  "
                             "host='0.0.0.0'"))
    return original


def url_fix(raw, port_map, has_api):
    try:
        u = urlparse(raw)
        explicit = u.port
    except ValueError:
        return None
    host = (u.hostname or "").lower()
    rest = (u.path or "") + (f"?{u.query}" if u.query else "")
    m = CODESPACE_RE.search(host)
    if m:
        old = int(m.group(1))
        why = "URL points at a Codespace, which the sandbox can't reach"
    elif host in LOCAL_HOSTS and explicit and explicit not in SANDBOX_PORTS:
        old = explicit
        why = f"URL uses port {old}, which nothing listens on in the sandbox"
    else:
        return None
    new = port_map.get(old) or (old if old in SANDBOX_PORTS else
                                (API_PORT if has_api else MAIN_PORT))
    return why, f"http://localhost:{new}{rest}"


def template_names(app_dir):
    tdir = os.path.join(app_dir, "templates")
    names = set()
    for root, _, files in os.walk(tdir):
        for f in files:
            names.add(os.path.relpath(os.path.join(root, f), tdir)
                      .replace(os.sep, "/"))
    return names


def scan_code(app_dir, port_map, has_api, rep):
    templates = template_names(app_dir)
    lower = {t.lower(): t for t in templates}
    for path, rel in py_files(app_dir):
        tree = parse(path)
        if tree is None or isinstance(tree, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                mods = ([a.name for a in node.names]
                        if isinstance(node, ast.Import) else [node.module or ""])
                for mod in mods:
                    top = mod.split(".")[0]
                    if top in ("fastapi", "streamlit"):
                        rep.action.append((
                            rel, node.lineno,
                            f"Uses {top}, which this sandbox doesn't run "
                            "(it runs Flask and Django).",
                            "Ask your teacher, or provide a Flask version."))
                    elif top == "flask_socketio":
                        rep.action.append((
                            rel, node.lineno,
                            "Uses Flask-SocketIO: its socketio.run() isn't "
                            "auto-fixed.",
                            "Make sure it runs with host='0.0.0.0' and "
                            "port=8000 (8001 for api.py)."))
            if isinstance(node, ast.Call):
                func = node.func
                fname = (func.attr if isinstance(func, ast.Attribute)
                         else getattr(func, "id", None))
                if (fname == "render_template" and node.args
                        and isinstance(node.args[0], ast.Constant)
                        and isinstance(node.args[0].value, str)
                        and templates):
                    want = node.args[0].value.lstrip("/")
                    if want not in templates:
                        real = lower.get(want.lower())
                        if real:
                            rep.action.append((
                                rel, node.lineno,
                                f"Template '{want}' doesn't exist, but "
                                f"'{real}' does (Linux is case-sensitive).",
                                f"Change it to  render_template(\"{real}\")"))
                        else:
                            rep.action.append((
                                rel, node.lineno,
                                f"Template '{want}' not found in templates/.",
                                "Add the file or fix the name."))
            if not (isinstance(node, ast.Constant)
                    and isinstance(node.value, str)):
                continue
            value = node.value
            for raw in re.findall(r"https?://[^\s'\"<>]+", value):
                fix = url_fix(raw, port_map, has_api)
                if fix:
                    rep.auto.append((rel, node.lineno, f"{fix[0]}: {raw} "
                                     "(redirected automatically)",
                                     f"Change it to  {fix[1]}"))
            if len(value) < 260 and "\n" not in value:
                if ABS_PATH_RE.match(value):
                    rep.action.append((
                        rel, node.lineno,
                        f"Absolute path from your own machine: {value}",
                        "Put the file in uploads/ and use a relative path, "
                        "e.g. "
                        f"'{os.path.basename(value.replace(chr(92), '/'))}'"))
                elif WINDOWS_PATH_RE.match(value):
                    rep.action.append((
                        rel, node.lineno,
                        f"Windows-style path with backslashes: {value}",
                        "Use forward slashes: "
                        f"'{value.replace(chr(92), '/')}'"))


def print_build_report(path):
    if not path or not os.path.isfile(path):
        return [], []
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return [], []
    return data.get("auto_fixed", []), data.get("needs_attention", [])


def main():
    p = argparse.ArgumentParser()
    p.add_argument("app_dir")
    p.add_argument("entry")
    p.add_argument("api", nargs="?", default="")
    p.add_argument("--build-report")
    p.add_argument("--port-map-out")
    args = p.parse_args()
    rep = Report()

    main_old = api_old = None
    if args.entry != "manage.py":
        main_old = check_run(os.path.join(args.app_dir, args.entry),
                             args.entry, MAIN_PORT, "Your main app", rep)
    if args.api:
        api_old = check_run(os.path.join(args.app_dir, args.api), args.api,
                            API_PORT, "Your API", rep)

    port_map = {}
    if main_old and main_old not in SANDBOX_PORTS:
        port_map[main_old] = MAIN_PORT
    if api_old and api_old not in SANDBOX_PORTS:
        port_map[api_old] = API_PORT  # API wins if both used the same port
    scan_code(args.app_dir, port_map, bool(args.api), rep)

    if args.port_map_out:
        with open(args.port_map_out, "w") as f:
            f.write(",".join(f"{o}:{n}" for o, n in port_map.items()))

    build_fixed, build_attention = print_build_report(args.build_report)
    bar = "=" * 70
    ports = f"main app ({args.entry}) -> {MAIN_PORT}" + (
        f"   API ({args.api}) -> {API_PORT}" if args.api else "")

    if not (rep.auto or rep.action or build_fixed or build_attention):
        print(f"✓ Pre-flight check passed: {ports}")
        return

    print(bar)
    print(" SANDBOX PRE-FLIGHT REPORT")
    print(f" Sandbox ports: {ports}")
    print(bar)
    if build_fixed or build_attention:
        print("\n Build (installing your app):")
        for msg in build_fixed:
            print(f"   ✓ auto-fixed: {msg}")
        for msg in build_attention:
            print(f"   ✗ needs attention: {msg}")
    if rep.action:
        print(f"\n ACTION NEEDED: {len(rep.action)} edit(s), your app will "
              "probably fail until these are fixed:\n")
        for i, (rel, line, what, fix) in enumerate(rep.action, 1):
            where = f"{rel} line {line}" if line else rel
            print(f" {i}. {where}\n    Problem: {what}\n    Fix:     {fix}\n")
    if rep.auto:
        print(f"\n AUTO-FIXED: {len(rep.auto)} item(s). Your app runs anyway; "
              "edit these to fix them\n permanently (needed outside the "
              "sandbox):\n")
        for i, (rel, line, what, fix) in enumerate(rep.auto, 1):
            where = f"{rel} line {line}" if line else rel
            print(f" {i}. {where}\n    Problem: {what}\n    Fix:     {fix}\n")
    print(" After editing files in uploads/, rebuild the container:")
    print("    docker-compose -f docker/docker-compose.yml up -d --build "
          "student-uploads")
    print(" Details: docs/upload-flask-app-setup-guide.md")
    print(bar)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # never block the launcher
        print(f"(pre-flight check skipped: {e})")
