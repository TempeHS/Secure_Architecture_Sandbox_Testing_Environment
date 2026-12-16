#!/usr/bin/env python3
"""Build-time preparation of a student app (runs during `docker build`).

Goal: the image ALWAYS builds, whatever state the student's upload is in.
Anything fixed automatically, or still needing the student's attention, is
written to a report that the launcher prints at start-up.

Steps:
  1. Layout:  extract a lone .zip; lift files out of a single sub-folder;
              delete committed virtualenvs/caches; fix Templates/Static case
  2. Requirements: decode UTF-16/BOM files, drop Windows-only and local-path
              lines, install all at once, falling back to line-by-line
  3. Imports:  install packages the code imports but requirements.txt forgot
  4. Sanity:   make sure Flask imports (fixes old Flask + Werkzeug 3 clash)

Usage: prepare_student_app.py <app_dir> <report_path>
"""

import ast
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile

ENTRY_POINTS = ("app.py", "main.py", "run.py", "manage.py")
JUNK_DIRS = {
    "venv", ".venv", "env", ".env", "virtualenv", "__pycache__",
    ".git", "node_modules", ".pytest_cache", ".mypy_cache",
}
# Packages that can't install on Linux (often in Windows `pip freeze` output)
WINDOWS_ONLY = {
    "pywin32", "pywin32-ctypes", "pywinpty", "wmi", "comtypes", "pypiwin32",
    "winshell", "windows-curses", "pyreadline", "pyreadline3", "winpty",
}
# import name -> pip package name, where they differ
IMPORT_TO_PIP = {
    "flask_wtf": "Flask-WTF", "flask_sqlalchemy": "Flask-SQLAlchemy",
    "flask_login": "Flask-Login", "flask_cors": "flask-cors",
    "flask_session": "Flask-Session", "flask_limiter": "Flask-Limiter",
    "flask_bcrypt": "Flask-Bcrypt", "flask_csp": "flask-csp",
    "flask_migrate": "Flask-Migrate", "flask_mail": "Flask-Mail",
    "flask_socketio": "Flask-SocketIO", "flask_restful": "Flask-RESTful",
    "flask_jwt_extended": "Flask-JWT-Extended", "flask_talisman": "flask-talisman",
    "flask_seasurf": "Flask-SeaSurf", "flask_caching": "Flask-Caching",
    "wtforms": "WTForms", "jwt": "PyJWT", "dotenv": "python-dotenv",
    "yaml": "PyYAML", "PIL": "Pillow", "cv2": "opencv-python-headless",
    "sklearn": "scikit-learn", "bs4": "beautifulsoup4", "jose": "python-jose",
    "dateutil": "python-dateutil", "pyotp": "PyOTP", "pyqrcode": "PyQRCode",
    "qrcode": "qrcode", "Crypto": "pycryptodome", "MySQLdb": "mysqlclient",
    "psycopg2": "psycopg2-binary", "magic": "python-magic",
    "itsdangerous": "itsdangerous", "markupsafe": "MarkupSafe",
    "jinja2": "Jinja2", "werkzeug": "Werkzeug", "django": "Django",
    "rest_framework": "djangorestframework", "corsheaders": "django-cors-headers",
}

report = {"auto_fixed": [], "needs_attention": [], "installed": []}


def fixed(msg):
    report["auto_fixed"].append(msg)
    print(f"[sandbox] auto-fixed: {msg}")


def attention(msg):
    report["needs_attention"].append(msg)
    print(f"[sandbox] needs attention: {msg}")


def pip(*args):
    cmd = [sys.executable, "-m", "pip", "install", "--no-cache-dir",
           "--disable-pip-version-check", "-q", *args]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode == 0, (r.stderr or r.stdout).strip()


# ---------------------------------------------------------------- 1. layout
def has_entry(path):
    return any(os.path.isfile(os.path.join(path, e)) for e in ENTRY_POINTS)


def fix_layout(app):
    if not has_entry(app):
        zips = [f for f in os.listdir(app) if f.lower().endswith(".zip")]
        if len(zips) == 1:
            with zipfile.ZipFile(os.path.join(app, zips[0])) as z:
                for m in z.namelist():  # refuse path traversal
                    dest = os.path.realpath(os.path.join(app, m))
                    if not dest.startswith(os.path.realpath(app) + os.sep):
                        attention(f"{zips[0]} has unsafe paths; extract it yourself")
                        break
                else:
                    z.extractall(app)
                    fixed(f"extracted {zips[0]} (next time extract it into uploads/)")

    if not has_entry(app):
        subs = [d for d in os.listdir(app)
                if os.path.isdir(os.path.join(app, d)) and d not in JUNK_DIRS
                and has_entry(os.path.join(app, d))]
        if len(subs) == 1:
            sub = os.path.join(app, subs[0])
            for name in os.listdir(sub):
                target = os.path.join(app, name)
                if os.path.exists(target):
                    continue  # keep what's already at the top level
                shutil.move(os.path.join(sub, name), target)
            fixed(f"moved files up out of the '{subs[0]}/' sub-folder "
                  "(put files directly in uploads/)")
        elif len(subs) > 1:
            attention("several sub-folders contain an app: " + ", ".join(subs)
                      + ". Keep only one app's files in uploads/")

    for root, dirs, _ in os.walk(app):
        for d in list(dirs):
            if d in JUNK_DIRS or os.path.isfile(os.path.join(root, d, "pyvenv.cfg")):
                shutil.rmtree(os.path.join(root, d), ignore_errors=True)
                dirs.remove(d)
                if d != "__pycache__":
                    fixed(f"removed '{os.path.relpath(os.path.join(root, d), app)}/' "
                          "(virtualenvs/caches don't belong in uploads/)")

    # Flask needs lower-case 'templates' and 'static' on Linux
    for want in ("templates", "static"):
        if os.path.isdir(os.path.join(app, want)):
            continue
        for d in os.listdir(app):
            if d.lower() == want and os.path.isdir(os.path.join(app, d)):
                os.rename(os.path.join(app, d), os.path.join(app, want))
                fixed(f"renamed '{d}/' to '{want}/' (Linux is case-sensitive)")


# ---------------------------------------------------------- 2. requirements
def read_requirements(path):
    raw = open(path, "rb").read()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16")
        fixed("requirements.txt was UTF-16 (Windows PowerShell); converted")
    else:
        text = raw.decode("utf-8-sig", errors="replace")
    keep, dropped = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name = re.split(r"[\s<>=!~;\[@]", line, maxsplit=1)[0].lower()
        if name in WINDOWS_ONLY or "sys_platform == \"win32\"" in line:
            dropped.append(line)
        elif line.startswith(("-e", "file:", "/", ".")) or "@ file:" in line:
            dropped.append(line)  # local paths/conda builds can't be installed
        else:
            keep.append(line)
    if dropped:
        fixed("skipped requirements that can't install on Linux: "
              + ", ".join(dropped))
    return keep


def install_requirements(app):
    path = os.path.join(app, "requirements.txt")
    if not os.path.isfile(path):
        attention("no requirements.txt. Add one listing your packages "
                  "(the sandbox will try to install what your code imports)")
        return
    reqs = read_requirements(path)
    if not reqs:
        return
    tmp = "/tmp/sandbox-requirements.txt"
    with open(tmp, "w") as f:
        f.write("\n".join(reqs) + "\n")
    ok, err = pip("-r", tmp)
    if ok:
        report["installed"].extend(reqs)
        return
    print("[sandbox] full install failed, retrying one package at a time")
    for line in reqs:
        ok, err = pip(line)
        if ok:
            report["installed"].append(line)
            continue
        name = re.split(r"[\s<>=!~;\[@]", line, maxsplit=1)[0]
        ok2, _ = pip(name)
        if ok2:
            report["installed"].append(name)
            fixed(f"'{line}' would not install; installed latest '{name}' "
                  "instead (update the version in requirements.txt)")
        else:
            last = err.splitlines()[-1] if err else "unknown error"
            attention(f"could not install '{line}': {last}")


# --------------------------------------------------------------- 3. imports
def local_modules(app):
    names = set()
    for root, dirs, files in os.walk(app):
        names.update(d for d in dirs)
        names.update(f[:-3] for f in files if f.endswith(".py"))
    return names


def imported_modules(app):
    mods = set()
    for root, dirs, files in os.walk(app):
        dirs[:] = [d for d in dirs if d not in JUNK_DIRS]
        for f in files:
            if not f.endswith(".py"):
                continue
            try:
                tree = ast.parse(open(os.path.join(root, f), "rb").read())
            except (SyntaxError, ValueError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    mods.update(a.name.split(".")[0] for a in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                    mods.add(node.module.split(".")[0])
    return mods


def install_missing_imports(app):
    local = local_modules(app)
    stdlib = set(sys.stdlib_module_names)
    for mod in sorted(imported_modules(app)):
        if mod in stdlib or mod in local or importlib.util.find_spec(mod):
            continue
        pkg = IMPORT_TO_PIP.get(mod, mod)
        ok, _ = pip(pkg)
        importlib.invalidate_caches()
        if ok and importlib.util.find_spec(mod):
            report["installed"].append(pkg)
            fixed(f"your code imports '{mod}' but requirements.txt doesn't list "
                  f"it; installed '{pkg}' (add '{pkg}' to requirements.txt)")
        else:
            attention(f"your code imports '{mod}', which isn't installed and "
                      f"couldn't be found on PyPI as '{pkg}'. Add the right "
                      "package name to requirements.txt")


# ---------------------------------------------------------------- 4. sanity
def flask_sanity():
    if not importlib.util.find_spec("flask"):
        return
    r = subprocess.run([sys.executable, "-c", "import flask"],
                       capture_output=True, text=True)
    if r.returncode == 0:
        return
    if "werkzeug" in r.stderr.lower() or "url_quote" in r.stderr:
        ok, _ = pip("Werkzeug<3")
        if ok:
            fixed("your Flask version needs an older Werkzeug; installed "
                  "Werkzeug<3 (add 'Werkzeug<3' to requirements.txt, or use "
                  "a newer Flask)")
            return
    attention("Flask is installed but fails to import: "
              + r.stderr.strip().splitlines()[-1])


def main():
    app, report_path = sys.argv[1], sys.argv[2]
    steps = (fix_layout, install_requirements, install_missing_imports)
    for step in steps:
        try:
            step(app)
        except Exception as e:  # never fail the build
            attention(f"sandbox preparation step '{step.__name__}' failed: {e}")
    try:
        flask_sanity()
    except Exception as e:
        attention(f"Flask check failed: {e}")
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)


if __name__ == "__main__":
    main()
