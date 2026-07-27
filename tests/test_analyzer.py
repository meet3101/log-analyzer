import sys, os
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))
from analyzer import FAILED_LOGIN_PATTERN, SUDO_PATTERN

def test_failed_login_pattern():
    line = "Jul 27 10:15:01 server sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 54321 ssh2"
    match = FAILED_LOGIN_PATTERN.search(line)
    assert match.group(2) == "admin"
    assert match.group(3) == "192.168.1.50"

def test_sudo_pattern():
    line = "Jul 27 10:17:15 server sudo: meet : TTY=pts/0 ; PWD=/home/meet ; USER=root ; COMMAND=/bin/systemctl restart nginx"
    match = SUDO_PATTERN.search(line)
    assert match.group(1) == "meet"
    assert "systemctl restart nginx" in match.group(2)