#!/usr/bin/env python3
"""Healthcheck for the student-uploads container.

Healthy when the main app answers on port 8000 and, if api.py exists, the API
answers on port 8001. Any HTTP response counts (a 404 or 401 still means the
server is up), because student apps may not have a "/" route.
"""

import os
import sys
import urllib.error
import urllib.request


def answers(port):
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5)
    except urllib.error.HTTPError:
        pass  # server responded with an error status: it is running
    except Exception as e:
        print(f"port {port} not responding: {e}")
        return False
    return True


ports = [8000] + ([8001] if os.path.exists("/app/api.py") else [])
sys.exit(0 if all(answers(p) for p in ports) else 1)
