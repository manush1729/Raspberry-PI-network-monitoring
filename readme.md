# Raspberry Pi IP Monitor

A Python-based IP monitoring system for Raspberry Pi that tracks public and private IP address changes, monitors internet connectivity, updates DuckDNS, sends Telegram notifications, and automatically configures an SSH port mapping through UPnP.

Designed to run continuously in the background using `systemd`.

## Features

- **Public IP Monitoring:** Detects changes in the public IPv4 address.
- **Private IP Monitoring:** Tracks changes in the Raspberry Pi's local IPv4 address.
- **DuckDNS Integration:** Automatically updates the configured DuckDNS hostname when the public IP changes.
- **Telegram Notifications:** Sends alerts for IP changes, connectivity issues, DuckDNS failures, and recovery events.
- **Internet Connectivity Monitoring:** Detects internet outages and recovery.
- **UPnP Port Mapping:** Attempts to configure an external SSH port mapping through the default gateway.
- **Automatic Port Selection:** Uses the default external SSH port when available and attempts alternative ports if necessary.
- **Persistent State:** Stores monitoring information and history in JSON files.
- **Rotating Logs:** Maintains application logs with automatic rotation.
- **Threaded Operation:** Runs connectivity monitoring independently of the main IP monitoring cycle.
- **Automatic Startup:** Runs as a background service through `systemd`.

## Project Structure

```text
IP_monitor/
│
├── ip_monitor.py
├── requirements.txt
├── .env
├── .gitignore
├── ip-monitor.service
│
├── data/
│   ├── state.json
│   ├── history.json
│   ├── alerts.json
│   └── connectivity_history.json
│
└── logs/
    └── monitor.log
```

**Note:** The `.env` file contains sensitive configuration and must not be committed to GitHub. The `data/` and `logs/` directories are generated during execution.

## Requirements

### Hardware

- Raspberry Pi 4 or compatible Raspberry Pi.
- Internet connection.
- Router with UPnP support (for automatic port mapping).

### Software

- Raspberry Pi OS.
- Python 3.
- pip.
- systemd.
- SSH server enabled on the Raspberry Pi.

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_GITHUB_USERNAME/YOUR_REPOSITORY.git
```

Navigate into the project directory:

```bash
cd YOUR_REPOSITORY
```

### 2. Install Python virtual environment support

```bash
sudo apt update
sudo apt install python3-full -y
```

### 3. Create a virtual environment

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

### 4. Install dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Configuration

Create a `.env` file in the project directory.

```env
# DuckDNS Configuration
DUCKDNS_SUBDOMAIN=YOUR_DUCKDNS_SUBDOMAIN
DUCKDNS_TOKEN=YOUR_DUCKDNS_TOKEN

# Telegram Configuration
TELEGRAM_BOT_TOKEN=YOUR_TELEGRAM_BOT_TOKEN
TELEGRAM_CHAT_ID=YOUR_TELEGRAM_CHAT_ID

# Monitoring Interval (seconds)
IP_CHECK_INTERVAL=300
```

### Configuration Parameters

| Variable | Description |
|---|---|
| `DUCKDNS_SUBDOMAIN` | DuckDNS subdomain to update |
| `DUCKDNS_TOKEN` | DuckDNS authentication token |
| `TELEGRAM_BOT_TOKEN` | Telegram bot token |
| `TELEGRAM_CHAT_ID` | Telegram destination chat ID |
| `IP_CHECK_INTERVAL` | Interval between main IP monitoring cycles |

**Important:** Replace the placeholders with your own values. Never publish your actual `.env` file or share its contents publicly.

## How It Works

### 1. Startup

When the application starts, it:

- Loads environment variables.
- Validates the configuration.
- Initializes logging and persistent JSON state.
- Detects the default gateway and local IP address.
- Checks whether SSH is listening.
- Attempts UPnP SSH port mapping.
- Sends a startup notification through Telegram.

### 2. IP Monitoring

The main monitoring cycle checks:

- Public IPv4 address.
- Private IPv4 address.

When a change is detected, the application updates its stored state and sends the appropriate Telegram notification.

### 3. DuckDNS Updates

After the public IP is obtained, the application attempts to update the configured DuckDNS hostname.

The update process:

- Validates the configured hostname and token.
- Sends the public IP to DuckDNS.
- Checks the response.
- Retries failed updates.
- Reports persistent failures through Telegram.

### 4. Connectivity Monitoring

A separate monitoring thread checks internet connectivity.

It detects:

- Connectivity loss.
- Continued connectivity failure.
- Internet recovery.

Telegram notifications are generated for outage and recovery events.

### 5. UPnP SSH Mapping

During startup, the application attempts to configure an SSH port mapping through the default gateway.

The intended mapping is:

- Internal destination: Raspberry Pi.
- Internal port: SSH port.
- External port: SSH port, if available.
- Alternative external ports: attempted if the preferred port is unavailable.

The application reports the UPnP result through Telegram.

UPnP failure does not prevent the IP monitoring functionality from running.

**Important:** UPnP availability depends on router configuration and network conditions. An established mapping does not guarantee that the Raspberry Pi is reachable from the public internet.

## Running the Application Manually

Activate the virtual environment:

```bash
source .venv/bin/activate
```

Run:

```bash
python ip_monitor.py
```

To stop the application, press:

```text
CTRL + C
```

## Running as a systemd Service

The application can run automatically in the background using `systemd`.

Create the service file:

```bash
sudo nano /etc/systemd/system/ip-monitor.service
```

Add the following configuration, replacing the paths and username placeholders with the appropriate local values:

```ini
[Unit]
Description=Raspberry Pi IP Monitoring Service
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=YOUR_PI_USERNAME
WorkingDirectory=/YOUR/PROJECT/PATH
ExecStart=/YOUR/PROJECT/PATH/.venv/bin/python /YOUR/PROJECT/PATH/ip_monitor.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Save the file and reload systemd:

```bash
sudo systemctl daemon-reload
```

Enable automatic startup:

```bash
sudo systemctl enable ip-monitor.service
```

Start the service:

```bash
sudo systemctl start ip-monitor.service
```

### Service Management Commands

Check service status:

```bash
sudo systemctl status ip-monitor.service
```

Restart:

```bash
sudo systemctl restart ip-monitor.service
```

Stop:

```bash
sudo systemctl stop ip-monitor.service
```

View live logs:

```bash
sudo journalctl -u ip-monitor.service -f
```

View recent logs:

```bash
sudo journalctl -u ip-monitor.service -n 100
```

## Data and Logging

The application maintains persistent information in JSON files.

| File | Purpose |
|---|---|
| `data/state.json` | Current monitoring state |
| `data/history.json` | IP address history |
| `data/alerts.json` | Alert state and history |
| `data/connectivity_history.json` | Connectivity events |
| `logs/monitor.log` | Application logs |

Logs use rotating file handling to prevent unlimited log growth.

## Security Considerations

- Never commit `.env` to a public repository.
- Never publish API tokens, bot tokens, chat IDs, or authentication credentials.
- Use SSH key-based authentication wherever possible.
- Avoid exposing SSH with password authentication enabled.
- Keep Raspberry Pi OS and Python dependencies updated.
- Review router UPnP settings and exposed port mappings.
- Understand the risks of exposing SSH to the public internet.
- UPnP mappings may remain active even after the monitoring application stops. Check and remove mappings manually when no longer required.
- Do not assume UPnP provides connectivity through CGNAT, double NAT, or ISP-level filtering.

## Troubleshooting

### Application does not start

Check the service:

```bash
sudo systemctl status ip-monitor.service
```

Review logs:

```bash
sudo journalctl -u ip-monitor.service -n 100
```

### Dependency errors

Activate the virtual environment and reinstall dependencies:

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Telegram notifications are not received

Check the Telegram bot token and chat ID in `.env`.

### DuckDNS updates fail

Verify the configured subdomain and token. Check internet connectivity and review the application logs.

### UPnP mapping fails

Verify that UPnP is enabled on the router and that the default gateway supports UPnP. Also check whether the network uses CGNAT or another upstream NAT arrangement.

## Dependencies

The project uses the following Python packages:

- `requests`
- `python-dotenv`
- `miniupnpc`

Install them using:

```bash
python -m pip install -r requirements.txt
```

## .gitignore

Recommended `.gitignore` configuration:

```gitignore
# Environment variables
.env

# Python virtual environments
.venv/
venv/

# Python cache
__pycache__/
*.py[cod]

# Runtime data and logs
data/
logs/
*.log

# Editor and OS files
.DS_Store
.vscode/
```
## License

This project is licensed under the MIT License.

Copyright (c) 2026 [Your Full Legal Name]

See the [LICENSE](LICENSE) file for details.

## Author

**Manush Sekaran C**

GitHub: `https://github.com/manush1729`

---

*Built to monitor network changes, maintain connectivity visibility, and automate IP-related tasks on Raspberry Pi.*
