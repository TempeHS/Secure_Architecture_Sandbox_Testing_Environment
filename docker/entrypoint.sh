#!/bin/bash
# Entrypoint script for student uploads container
#
# Finds the student's entry point (app.py, main.py, run.py, manage.py, or any
# single .py file that creates a Flask app), plus an optional api.py, and runs
# them through the sandbox wrappers, which self-heal common problems:
#   run_student_app.py  Flask: forces host 0.0.0.0 + sandbox port, redirects
#                       Codespace/old-port URLs, diagnoses start-up crashes
#   run_django.py       Django: any settings name, ALLOWED_HOSTS/CSRF, migrate
#
# If the app fails to start, the container stays up (instead of restart-
# looping) so `docker logs student_uploads` shows one clear explanation.

set -u

APP_DIR="/app"
MAIN_PORT=8000
API_PORT=8001
SANDBOX_LIB="/usr/local/lib/sandbox"
BUILD_REPORT="$SANDBOX_LIB/build_report.json"
PORT_MAP_FILE="/tmp/sandbox_port_map"
STARTUP_GRACE=60   # a crash within this many seconds = "failed to start"
REBUILD="docker-compose -f docker/docker-compose.yml up -d --build student-uploads"

cd "$APP_DIR"
export PYTHONUNBUFFERED=1
# Lets Werkzeug's debug reloader re-run our wrapper with `python -m`
export PYTHONPATH="$SANDBOX_LIB${PYTHONPATH:+:$PYTHONPATH}"

# Keep the container alive with a message, without a restart loop.
# Responds to `docker stop` immediately.
stay_up_failed() {
    echo
    echo "======================================================================"
    echo " The container is staying up so you can read the messages above."
    echo " Fix your files in uploads/, then rebuild:"
    echo "    $REBUILD"
    echo "======================================================================"
    trap 'exit 0' TERM INT
    sleep infinity &
    wait $!
    exit 0
}

# ------------------------------------------------------ detect entry point
ENTRY_FILE=""
for candidate in app.py main.py run.py manage.py; do
    if [ -f "$candidate" ]; then
        ENTRY_FILE="$candidate"
        break
    fi
done

if [ -z "$ENTRY_FILE" ]; then
    # Self-heal: a single other .py file that creates a Flask app
    ENTRY_FILE=$(python - <<'EOF'
import glob
hits = [f for f in sorted(glob.glob("*.py"))
        if f != "api.py" and "Flask(" in open(f, errors="ignore").read()]
print(hits[0] if len(hits) == 1 else "")
EOF
)
    if [ -n "$ENTRY_FILE" ]; then
        echo "[sandbox] auto-fixed: no app.py/main.py/run.py found; using" \
             "$ENTRY_FILE (rename it app.py to make this permanent)"
    fi
fi

if [ -z "$ENTRY_FILE" ]; then
    echo "=== Student Application Launcher ==="
    echo "ERROR: No application entry point found in uploads/."
    echo "Files found: $(ls -A | tr '\n' ' ')"
    echo
    echo "Place ONE of these directly in uploads/ (not inside a sub-folder):"
    echo "  - app.py    (Flask)"
    echo "  - main.py   (Flask)"
    echo "  - run.py    (Flask)"
    echo "  - manage.py (Django)"
    echo "Optionally add api.py for a separate API server (port $API_PORT)."
    stay_up_failed
fi

API_FILE=""
if [ -f "api.py" ] && [ "$ENTRY_FILE" != "api.py" ]; then
    API_FILE="api.py"
fi

echo "=== Student Application Launcher ==="
echo "Detected entry point: $ENTRY_FILE (port $MAIN_PORT)"
[ -n "$API_FILE" ] && echo "Detected API server:  $API_FILE (port $API_PORT)"

# --------------------------------------------------------- pre-flight check
python "$SANDBOX_LIB/check_student_app.py" "$APP_DIR" "$ENTRY_FILE" "$API_FILE" \
    --build-report "$BUILD_REPORT" --port-map-out "$PORT_MAP_FILE" || true
export SANDBOX_PORT_MAP="$(cat "$PORT_MAP_FILE" 2>/dev/null)"
export SANDBOX_HAS_API=$([ -n "$API_FILE" ] && echo 1 || echo 0)

if [ "$ENTRY_FILE" = "manage.py" ]; then
    echo "Django application detected"
    MAIN_CMD=(python "$SANDBOX_LIB/run_django.py" "$APP_DIR" "$MAIN_PORT")
else
    echo "Flask application detected - running $ENTRY_FILE"
    MAIN_CMD=(python -m run_student_app "$ENTRY_FILE" "$MAIN_PORT")
fi

# ------------------------------------------------------------- supervise
START=$(date +%s)
PIDS=()
"${MAIN_CMD[@]}" &
MAIN_PID=$!
PIDS+=("$MAIN_PID")
API_PID=""
if [ -n "$API_FILE" ]; then
    python -m run_student_app "$API_FILE" "$API_PORT" &
    API_PID=$!
    PIDS+=("$API_PID")
fi

stop_all() {
    kill -TERM "${PIDS[@]}" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap 'stop_all; exit 143' TERM INT

wait -n "${PIDS[@]}"
STATUS=$?
ELAPSED=$(( $(date +%s) - START ))

if ! kill -0 "$MAIN_PID" 2>/dev/null; then
    WHO="$ENTRY_FILE"
else
    WHO="$API_FILE"
fi
echo
echo "[sandbox] $WHO stopped (exit status $STATUS) after ${ELAPSED}s"
if [ "$STATUS" = "137" ]; then
    echo "[sandbox] Exit 137 usually means it ran out of memory (limit 512 MB)."
    echo "          Large libraries or loading big files at start-up can cause this."
fi
stop_all

if [ "$ELAPSED" -lt "$STARTUP_GRACE" ]; then
    echo "[sandbox] $WHO failed to start. See the explanation above."
    stay_up_failed
fi

# It ran for a while, then crashed: exit so Docker's restart policy restarts it
exit "$STATUS"
