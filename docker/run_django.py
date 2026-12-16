#!/usr/bin/env python3
"""Run a student's Django project with sandbox self-healing.

  - Uses the project's own settings module (read from manage.py), so any
    project name works, not only 'config'
  - Layers sandbox-only settings on top WITHOUT editing the student's files:
      ALLOWED_HOSTS = ['*']             (else "400 Bad Request" in Codespaces)
      CSRF_TRUSTED_ORIGINS += Codespaces (else "CSRF verification failed")
  - Runs `migrate` automatically (else "no such table" errors)
  - Starts runserver on 0.0.0.0:<port>

Usage: run_django.py <app_dir> <port>
"""

import os
import re
import subprocess
import sys

APP, PORT = sys.argv[1], sys.argv[2]
SHIM_DIR = "/tmp/sandbox_django"
TAG = "[sandbox:django]"


def log(msg):
    print(f"{TAG} {msg}", flush=True)


def settings_module():
    try:
        text = open(os.path.join(APP, "manage.py"), encoding="utf-8").read()
        m = re.search(r"DJANGO_SETTINGS_MODULE['\"]\s*,\s*['\"]([\w.]+)['\"]",
                      text)
        if m:
            return m.group(1)
    except OSError:
        pass
    for root, dirs, files in os.walk(APP):
        dirs[:] = [d for d in dirs if not d.startswith((".", "venv"))]
        if "settings.py" in files:
            rel = os.path.relpath(os.path.join(root, "settings"), APP)
            return rel.replace(os.sep, ".")
    return None


def main():
    original = settings_module()
    env = dict(os.environ)
    if original:
        os.makedirs(SHIM_DIR, exist_ok=True)
        with open(os.path.join(SHIM_DIR, "sandbox_settings.py"), "w") as f:
            f.write(
                f"from {original} import *  # noqa: F401,F403\n"
                "ALLOWED_HOSTS = ['*']\n"
                "CSRF_TRUSTED_ORIGINS = list(globals().get("
                "'CSRF_TRUSTED_ORIGINS', [])) + [\n"
                "    'https://*.app.github.dev',\n"
                f"    'http://localhost:{PORT}', 'http://127.0.0.1:{PORT}',\n"
                "]\n")
        env["DJANGO_SETTINGS_MODULE"] = "sandbox_settings"
        env["PYTHONPATH"] = os.pathsep.join(
            p for p in (SHIM_DIR, APP, env.get("PYTHONPATH")) if p)
        log(f"using your settings '{original}' plus sandbox overrides: "
            "ALLOWED_HOSTS=['*'], CSRF_TRUSTED_ORIGINS for Codespaces")
    else:
        log("couldn't find your settings module; running manage.py as-is")

    r = subprocess.run([sys.executable, "manage.py", "migrate", "--noinput"],
                       cwd=APP, env=env, capture_output=True, text=True)
    if r.returncode == 0:
        log("auto-fixed: ran 'manage.py migrate' (database tables are ready)")
    else:
        tail = (r.stderr or r.stdout).strip().splitlines()[-3:]
        log("'manage.py migrate' failed (the server will still start):")
        for line in tail:
            print(f"    {line}", flush=True)

    os.chdir(APP)
    os.execvpe(sys.executable,
               [sys.executable, "manage.py", "runserver", f"0.0.0.0:{PORT}"],
               env)


if __name__ == "__main__":
    main()
