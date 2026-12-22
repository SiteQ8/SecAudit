#!/bin/bash
# Makes a virtual environment beside this file and installs what SecAudit needs.
set -e
cd "$(dirname "$0")"

if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    echo "SecAudit needs Python 3.10 or later. This is $(python3 --version)."
    exit 1
fi

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

echo
echo "Installed. To assess a site you own or may test:"
echo "  .venv/bin/python secaudit.py https://staging.bank.example"
