import sqlite3
import subprocess
import re
import datetime
import requests
import os

DB = "/opt/auto-defense/defense.db"

LOG_AUTH = "/var/log/auth.log"
LOG_SYS = "/var/log/syslog"

FAILED_LOGIN_THRESHOLD = 5
BAN_DURATION_MIN = 60

WHITELIST = [
    "127.0.0.1",
    "192.168.1.1"
]

TELEGRAM_TOKEN = "BOT_TOKEN"
CHAT_ID = "CHAT_ID"


def alert(msg):
    try:
        requests.get(
            f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
            params={"chat_id": CHAT_ID, "text": msg}
        )
    except:
        pass


def save_ban(ip, reason):
    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cur.execute(
        "INSERT INTO bans(ip, reason, ban_time) VALUES (?, ?, ?)",
        (ip, reason, now)
    )

    conn.commit()
    conn.close()


def ban_ip(ip, reason):
    if ip in WHITELIST:
        return

    if os.system(f"iptables -C INPUT -s {ip} -j DROP >/dev/null 2>&1") != 0:
        subprocess.run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"])
        save_ban(ip, reason)
        alert(f"IP BLOQUÉE : {ip} | {reason}")


def cleanup():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    cur.execute("SELECT ip, ban_time FROM bans")
    rows = cur.fetchall()

    now = datetime.datetime.now()

    for ip, t in rows:
        bt = datetime.datetime.strptime(t, "%Y-%m-%d %H:%M:%S")

        if (now - bt).seconds > BAN_DURATION_MIN * 60:
            subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"])
            cur.execute("DELETE FROM bans WHERE ip=?", (ip,))
            alert(f"Déblocage : {ip}")

    conn.commit()
    conn.close()


def detect_ssh():
    ips = {}

    with open(LOG_AUTH, "r") as f:
        for line in f.readlines()[-500:]:

            m = re.search(r"Failed password.*from (\d+\.\d+\.\d+\.\d+)", line)

            if m:
                ip = m.group(1)
                ips[ip] = ips.get(ip, 0) + 1

    for ip, count in ips.items():
        if count >= FAILED_LOGIN_THRESHOLD:
            ban_ip(ip, f"Brute force SSH ({count})")


def detect_firewall():
    counts = {}

    with open(LOG_SYS, "r") as f:
        for line in f.readlines()[-500:]:

            if "IPTABLES:" in line:
                m = re.search(r"SRC=(\d+\.\d+\.\d+\.\d+)", line)

                if m:
                    ip = m.group(1)
                    counts[ip] = counts.get(ip, 0) + 1

    for ip, count in counts.items():
        if count > 20:
            ban_ip(ip, f"Firewall flood ({count})")


def main():
    detect_ssh()
    detect_firewall()
    cleanup()


if __name__ == "__main__":
    main()