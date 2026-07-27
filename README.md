# Linux Log Analyzer & Alerting Tool

A Python tool that parses Linux authentication logs to detect suspicious activity, including brute-force SSH login attempts and sudo command usage, and raises alerts when a source IP crosses a configurable failed-login threshold.

## Features

- Parses failed SSH login attempts and groups them by source IP
- Tracks sudo command usage per user
- Raises alerts when an IP exceeds a configurable failed-login threshold (brute-force detection)
- Includes a realistic sample log file for demonstration
- Unit tested with pytest

## Tech Stack

- Python 3
- Regex-based log parsing
- Pytest for testing

## How to Run

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

python src/analyzer.py sample_logs/auth.log
```

## Demo
![Log analyzer demo](docs/screenshots/log-analyzer-demo.png)

## Testing

```bash
pytest
```

## Notes

Developed and tested using a generated sample auth log (sample_logs/auth.log), since WSL2 does not run a full systemd/login stack and therefore doesn't generate real SSH authentication logs by default. In a real deployment, this tool would point directly at /var/log/auth.log on a Linux server.

## Limitations and Future Work

- Currently analyzes a static log file; could be extended to tail logs in real time
- Alerting is print-based; could be extended to send email/webhook/Slack notifications
- Threshold is static; could be made configurable via a YAML config file, consistent with the approach used in my Python firewall project

## What I Learned

Building this reinforced how brute-force detection tools like fail2ban work under the hood: grouping failed login events by source IP within a time window and triggering a response once a threshold is crossed. Writing the regex patterns for real-world log formats was also a good exercise in handling messy, inconsistent text reliably.
