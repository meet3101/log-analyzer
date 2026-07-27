import re
import sys
from collections import defaultdict
from datetime import datetime

FAILED_LOGIN_PATTERN = re.compile(
    r'Failed password for (invalid user )?(\S+) from (\S+) port (\d+)'
)
SUDO_PATTERN = re.compile(
    r'sudo:\s+(\S+)\s+:.*COMMAND=(.+)'
)

FAILED_LOGIN_THRESHOLD = 3  # alert if an IP fails this many times

def analyze_log(filepath):
    failed_attempts = defaultdict(list)
    sudo_commands = []

    with open(filepath, 'r') as f:
        for line in f:
            login_match = FAILED_LOGIN_PATTERN.search(line)
            if login_match:
                user, ip = login_match.group(2), login_match.group(3)
                failed_attempts[ip].append(user)

            sudo_match = SUDO_PATTERN.search(line)
            if sudo_match:
                user, command = sudo_match.group(1), sudo_match.group(2)
                sudo_commands.append((user, command))

    print("=" * 50)
    print("LOG ANALYSIS REPORT")
    print("=" * 50)

    print("\n--- Failed Login Attempts by Source IP ---")
    alerts = []
    for ip, users in failed_attempts.items():
        print(f"{ip}: {len(users)} failed attempts (users tried: {', '.join(set(users))})")
        if len(users) >= FAILED_LOGIN_THRESHOLD:
            alerts.append(ip)

    print("\n--- Sudo Command Usage ---")
    for user, command in sudo_commands:
        print(f"User '{user}' ran: {command}")

    print("\n--- ALERTS ---")
    if alerts:
        for ip in alerts:
            print(f"[ALERT] Possible brute-force attempt from {ip} "
                  f"({len(failed_attempts[ip])} failed logins, threshold: {FAILED_LOGIN_THRESHOLD})")
    else:
        print("No alerts triggered.")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python analyzer.py <logfile>")
        sys.exit(1)
    analyze_log(sys.argv[1])