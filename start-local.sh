#!/bin/sh
cd "$(dirname "$0")" || exit 1
if [ "$1" = web ]; then
    exec .venv/bin/uvicorn app:app --host 127.0.0.1 --port 8619
fi
exec .venv/bin/python -u publish.py "$1"
