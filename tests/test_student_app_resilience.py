#!/usr/bin/env python3
"""Tests for the student-uploads self-healing helpers in docker/.

Covers the logic that lets imperfect student apps run in the sandbox:
  - prepare_student_app.py: layout fixes and requirements clean-up (build time)
  - check_student_app.py:   pre-flight report and old->new port map
  - run_student_app.py:     URL redirection and crash diagnosis (run time)

The full build/run behaviour is exercised against real containers by hand;
these tests pin down the decision logic without needing Docker.
"""

import io
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

DOCKER_DIR = Path(__file__).parent.parent / "docker"
sys.path.insert(0, str(DOCKER_DIR))

import prepare_student_app as prep  # noqa: E402
import run_student_app as runner  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_report():
    prep.report = {"auto_fixed": [], "needs_attention": [], "installed": []}
    yield


# ------------------------------------------------- prepare_student_app.py
def test_files_in_single_subfolder_are_moved_up(tmp_path):
    (tmp_path / "MyProject").mkdir()
    (tmp_path / "MyProject" / "app.py").write_text("x = 1\n")
    prep.fix_layout(str(tmp_path))
    assert (tmp_path / "app.py").exists()
    assert any("sub-folder" in m for m in prep.report["auto_fixed"])


def test_lone_zip_is_extracted_and_lifted(tmp_path):
    with zipfile.ZipFile(tmp_path / "project.zip", "w") as z:
        z.writestr("repo-main/main.py", "x = 1\n")
        z.writestr("repo-main/api.py", "y = 2\n")
    prep.fix_layout(str(tmp_path))
    assert (tmp_path / "main.py").exists()
    assert (tmp_path / "api.py").exists()


def test_zip_with_path_traversal_is_not_extracted(tmp_path):
    with zipfile.ZipFile(tmp_path / "evil.zip", "w") as z:
        z.writestr("../escaped.py", "x = 1\n")
    prep.fix_layout(str(tmp_path))
    assert not (tmp_path.parent / "escaped.py").exists()
    assert any("unsafe" in m for m in prep.report["needs_attention"])


def test_virtualenv_removed_and_templates_case_fixed(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / "myenv").mkdir()
    (tmp_path / "myenv" / "pyvenv.cfg").write_text("home = /usr\n")
    (tmp_path / "Templates").mkdir()
    prep.fix_layout(str(tmp_path))
    assert not (tmp_path / "myenv").exists()
    assert (tmp_path / "templates").is_dir()


def test_utf16_requirements_with_windows_only_packages(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_bytes("Flask==3.0.0\r\npywin32==306\r\n-e .\r\n"
                    .encode("utf-16"))
    assert prep.read_requirements(str(req)) == ["Flask==3.0.0"]
    fixed = " ".join(prep.report["auto_fixed"])
    assert "UTF-16" in fixed and "pywin32" in fixed


def test_imports_found_excluding_local_modules(tmp_path):
    (tmp_path / "app.py").write_text(
        "import os\nfrom flask_cors import CORS\nimport helpers\n")
    (tmp_path / "helpers.py").write_text("")
    mods = prep.imported_modules(str(tmp_path))
    assert {"os", "flask_cors", "helpers"} <= mods
    assert "helpers" in prep.local_modules(str(tmp_path))
    assert prep.IMPORT_TO_PIP["flask_cors"] == "flask-cors"


# --------------------------------------------------- check_student_app.py
def run_check(app_dir, entry, api=""):
    port_map = app_dir / "port_map"
    out = subprocess.run(
        [sys.executable, str(DOCKER_DIR / "check_student_app.py"),
         str(app_dir), entry, api, "--port-map-out", str(port_map)],
        capture_output=True, text=True, check=True).stdout
    return out, port_map.read_text()


def test_check_maps_student_ports_and_flags_codespace_urls(tmp_path):
    (tmp_path / "main.py").write_text(
        "from flask import Flask\nimport requests\napp = Flask(__name__)\n"
        "requests.post('https://x-y-3000.app.github.dev/login')\n"
        "app.run(debug=True, host='0.0.0.0', port=5000)\n")
    (tmp_path / "api.py").write_text(
        "from flask import Flask\napi = Flask(__name__)\n"
        "api.run(host='0.0.0.0', port=3000)\n")
    out, port_map = run_check(tmp_path, "main.py", "api.py")
    assert port_map == "5000:8000,3000:8001"
    assert "AUTO-FIXED" in out
    assert "http://localhost:8001/login" in out


def test_check_flags_paths_and_template_case(tmp_path):
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "index.html").write_text("")
    (tmp_path / "app.py").write_text(
        "from flask import Flask, render_template\napp = Flask(__name__)\n"
        "DB = 'databaseFiles\\\\database.db'\n"
        "CFG = '/workspaces/MyRepo/config.json'\n"
        "def home():\n    return render_template('Index.html')\n"
        "app.run(host='0.0.0.0', port=8000)\n")
    out, _ = run_check(tmp_path, "app.py")
    assert "ACTION NEEDED: 3" in out
    assert "'databaseFiles/database.db'" in out
    assert "Absolute path" in out
    assert 'render_template("index.html")' in out


def test_check_passes_clean_app(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n"
        "app.run(debug=True, host='0.0.0.0', port=8000)\n")
    out, port_map = run_check(tmp_path, "app.py")
    assert "Pre-flight check passed" in out
    assert port_map == ""


# ----------------------------------------------------- run_student_app.py
def test_codespace_and_old_port_urls_redirected(monkeypatch):
    monkeypatch.setattr(runner, "PORT_MAP", {3000: 8001, 5000: 8000})
    monkeypatch.setattr(runner, "HAS_API", True)
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    rw = runner.rewrite_url
    assert (rw("https://abc-def-3000.app.github.dev/get?x=1")
            == "http://localhost:8001/get?x=1")
    assert rw("http://localhost:3000/add") == "http://localhost:8001/add"
    assert rw("http://127.0.0.1:5000") == "http://localhost:8000"
    # Unrelated URLs are untouched
    assert rw("https://api.example.com/v1") == "https://api.example.com/v1"
    assert rw("http://localhost:8001/x") == "http://localhost:8001/x"


@pytest.mark.parametrize("exc, expected", [
    (ModuleNotFoundError("No module named 'flask_cors'", name="flask_cors"),
     "requirements.txt"),
    (FileNotFoundError(2, "No such file", "/workspaces/Repo/data.db"),
     "relative path"),
    (FileNotFoundError(2, "No such file", "databaseFiles\\database.db"),
     "forward slashes"),
    (ImportError("cannot import name 'url_quote' from 'werkzeug.urls'"),
     "Werkzeug<3"),
])
def test_crash_diagnosis(exc, expected):
    _, fix = runner.diagnose(exc)
    assert expected in fix
