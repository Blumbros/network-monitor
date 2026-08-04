# Network Monitor

A lightweight network monitoring tool written in Bash.

## Features

- Capture network traffic using TShark
- Analyze network protocols
- Detect suspicious TCP ports
- Monitor DNS activity
- Detect new devices in the local network
- Detect high packet activity from a single IP
- Risk assessment (NORMAL / LOW / MEDIUM / HIGH)
- Email alerts for suspicious activity
- Automatic log generation
- Automatic cleanup of old reports and captures
- Continuous monitoring
- systemd service support

## Requirements

- Linux
- Bash
- TShark / Wireshark
- msmtp
- systemd

## Installation

```bash
git clone https://github.com/Blumbros/network-monitor.git
cd network-monitor
chmod +x network_monitor.sh
```

## Configuration

Edit the following variables before running:

- `recipient_email`
- `interface`
- `project_dir`

## Run

```bash
bash network_monitor.sh
```

## Run as a service

```bash
sudo systemctl enable network-monitor.service
sudo systemctl start network-monitor.service
```

## Project Structure

```
network-monitor/
├── network_monitor.example.sh
├── network-monitor.service
├── .gitignore
└── README.md
```

## Author

Created by **Blumbros**
