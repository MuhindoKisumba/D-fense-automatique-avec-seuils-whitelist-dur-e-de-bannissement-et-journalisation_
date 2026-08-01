#!/bin/bash

APP_DIR="/opt/auto-defense"
PY_SCRIPT="$APP_DIR/defense.py"

sudo apt update
sudo apt install -y python3 python3-pip sqlite3 iptables

pip3 install requests

sudo mkdir -p $APP_DIR

sqlite3 $APP_DIR/defense.db <<EOF
CREATE TABLE IF NOT EXISTS bans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT,
    reason TEXT,
    ban_time TEXT
);
EOF