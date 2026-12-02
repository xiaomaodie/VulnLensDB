#!/usr/bin/env bash
set -euo pipefail
umask 077
python - <<'PY'
from pathlib import Path
import secrets

path = Path.home() / ".config/vulnlens/session.key"
path.parent.mkdir(parents=True, exist_ok=True)
try:
    with path.open("x") as key:
        key.write(secrets.token_hex(32))
except FileExistsError:
    pass
PY
