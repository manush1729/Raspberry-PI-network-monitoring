
import os
import re
import sys
import json
import time
import socket
import ipaddress
import logging
import threading
import subprocess
from urllib.parse import urlsplit

from pathlib import Path
from datetime import datetime
from logging.handlers import RotatingFileHandler

import requests
from dotenv import load_dotenv


# ============================================================
# 1. INITIAL CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "data"
LOG_DIR = BASE_DIR / "logs"

STATE_FILE = DATA_DIR / "state.json"
HISTORY_FILE = DATA_DIR / "history.json"
ALERT_FILE = DATA_DIR / "alerts.json"
LOG_FILE = LOG_DIR / "monitor.log"
CONNECTIVITY_HISTORY_FILE = DATA_DIR / "connectivity_history.json"

OUTAGE_RETRY_INTERVAL = 15
CONNECTIVITY_CHECK_INTERVAL = 2
CONNECTIVITY_TIMEOUT = 5

# Coordinates the main IP loop with the independent connectivity monitor.
STATE_LOCK = threading.RLock()
monitoring_wakeup = threading.Event()
DATA_DIR.mkdir(exist_ok=True)
LOG_DIR.mkdir(exist_ok=True)

load_dotenv(BASE_DIR / ".env")

DUCKDNS_SUBDOMAIN = os.getenv("DUCKDNS_SUBDOMAIN", "").strip()
DUCKDNS_TOKEN = os.getenv("DUCKDNS_TOKEN", "").strip()

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()

try:
    CHECK_INTERVAL = int(os.getenv("IP_CHECK_INTERVAL", "300"))
except ValueError:
    raise SystemExit("Invalid IP_CHECK_INTERVAL configuration.")

if CHECK_INTERVAL <= 0:
    raise SystemExit("IP_CHECK_INTERVAL must be greater than zero.")

REQUEST_TIMEOUT = 10
DUCKDNS_RETRIES = 3
DUCKDNS_URL = "https://www.duckdns.org/update"
TELEGRAM_API = "https://api.telegram.org"

# Never enable HTTP debug logging in this application.
logging.getLogger("urllib3").setLevel(logging.CRITICAL)
logging.getLogger("requests").setLevel(logging.CRITICAL)


# ============================================================
# 2. LOGGING CONFIGURATION
# ============================================================

file_handler = RotatingFileHandler(
    LOG_FILE,
    maxBytes=20 * 1024 * 1024,
    backupCount=5,
    encoding="utf-8"
)

console_handler = logging.StreamHandler(sys.stdout)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[file_handler, console_handler],
    force=True
)

logger = logging.getLogger("IPMonitor")


# ============================================================
# 3. GENERAL HELPERS
# ============================================================

def current_timestamp():
    return datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

def load_json(file_path, default):
    try:
        with open(file_path, "r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, ValueError, TypeError):
        return default


def save_json(file_path, data):
    """
    Atomically save JSON data.
    """

    temporary_file = file_path.with_suffix(
        file_path.suffix + ".tmp"
    )

    try:
        with open(temporary_file, "w", encoding="utf-8") as file:
            json.dump(data, file, indent=4)

        os.replace(temporary_file, file_path)
        return True

    except OSError:
        logger.error("Unable to save application data.")
        return False


def validate_ipv4(address):
    try:
        parsed = ipaddress.ip_address(address)

        if isinstance(parsed, ipaddress.IPv4Address):
            return str(parsed)

    except (ValueError, TypeError):
        pass

    return None


# ============================================================
# 4. PUBLIC IP DETECTION
# ============================================================

def get_public_ip():

    try:
        response = requests.get(
            "https://api.ipify.org",
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False
        )

        if response.status_code != 200:
            return None

        address = validate_ipv4(response.text.strip())

        if address and ipaddress.ip_address(address).is_global:
            return address

        return None

    except requests.RequestException:
        # Never log raw exceptions.
        # They may contain sensitive request details.
        return None


# ============================================================
# 5. PRIVATE IP DETECTION
# ============================================================

def get_private_ip():

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    try:
        # UDP connect selects the outbound interface.
        # It does not send application data to the destination.
        sock.connect(("1.1.1.1", 80))

        address = sock.getsockname()[0]
        parsed = ipaddress.ip_address(address)

        if (
            isinstance(parsed, ipaddress.IPv4Address)
            and not parsed.is_loopback
            and not parsed.is_link_local
            and not parsed.is_unspecified
        ):
            return str(parsed)

        return None

    except OSError:
        return None

    finally:
        sock.close()

def check_internet_connectivity():

    # Check whether a usable outbound IPv4 address exists.
    if not get_private_ip():
        return False, (
            "No usable outbound IPv4 address/default route. "
            "Check Wi-Fi, Ethernet, and router connectivity."
        )

    # Check DNS resolution.
    resolved = False

    for hostname in ("example.com", "cloudflare.com"):
        try:
            socket.getaddrinfo(
                hostname,
                443,
                family=socket.AF_INET,
                type=socket.SOCK_STREAM
            )
            resolved = True
            break
        except OSError:
            continue

    if not resolved:
        return False, (
            "DNS lookup failed. Possible DNS resolver issue."
        )

    # Check external HTTPS connectivity.
    test_urls = (
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://www.google.com/generate_204"
    )

    for test_url in test_urls:
        try:
            response = requests.get(
                test_url,
                timeout=CONNECTIVITY_TIMEOUT,
                allow_redirects=True
            )

            if 200 <= response.status_code < 500:
                return True, "Internet connectivity is available."

        except requests.RequestException:
            continue

    return False, (
        "DNS is working, but external HTTPS checks failed. "
        "Possible ISP/upstream outage, routing issue, "
        "firewall/proxy restriction, or certificate issue."
    )
# ============================================================
# 6. HOSTNAME DETECTION
# ============================================================

def get_hostname():
    try:
        return socket.gethostname()
    except OSError:
        return "unknown"




# ============================================================
# 7. RASPBERRY PI UPnP / SSH PORT MAPPING
# ============================================================

SSH_INTERNAL_PORT = 22
SSH_EXTERNAL_PORT_CANDIDATES = [22] + list(range(2222, 2323))
UPNP_DESCRIPTION = "Raspberry Pi SSH access"


def get_default_gateway():
    """Read the IPv4 default gateway from the Linux routing table."""
    try:
        result = subprocess.run(
            ["ip", "-4", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False
        )
        for line in result.stdout.splitlines():
            fields = line.split()
            if "via" in fields:
                index = fields.index("via") + 1
                if index < len(fields):
                    return validate_ipv4(fields[index])
    except (OSError, subprocess.SubprocessError):
        logger.warning("Unable to read the default gateway.")
    return None


def discover_default_gateway_igd(gateway):
    """Find an SSDP IGD description URL whose host is the default gateway."""
    request = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    ).encode("ascii")

    locations = set()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
            sock.settimeout(0.4)
            sock.sendto(request, ("239.255.255.250", 1900))
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                try:
                    response, _ = sock.recvfrom(65507)
                except socket.timeout:
                    continue
                for line in response.decode("utf-8", errors="ignore").splitlines():
                    if line.lower().startswith("location:"):
                        location = line.split(":", 1)[1].strip()
                        if urlsplit(location).hostname == gateway:
                            locations.add(location)
    except OSError:
        return None
    return next(iter(locations), None)


def configure_upnp_ssh(local_ip=None, refresh_existing=False):
    """
    Map an external TCP port to this Pi's SSH port through its default gateway.

    When refresh_existing=True, an existing mapping created by this
    application is moved from its old LAN address to local_ip. Mappings
    belonging to other devices are never modified.
    """
    result = {"success": False, "external_port": None, "status": "UPnP not configured"}
    gateway = get_default_gateway()
    local_ip = validate_ipv4(local_ip) if local_ip else get_private_ip()

    if not gateway:
        result["status"] = "Default gateway not found"
        logger.warning("UPnP unavailable: default gateway was not found.")
        return result
    if not local_ip:
        result["status"] = "Raspberry Pi LAN IPv4 not found"
        logger.warning("UPnP unavailable: Pi LAN IPv4 was not found.")
        return result

    try:
        with socket.create_connection((local_ip, SSH_INTERNAL_PORT), timeout=2):
            pass
    except OSError:
        result["status"] = "SSH is not listening on local port 22"
        logger.warning("UPnP skipped: SSH is not accepting connections on port 22.")
        return result

    try:
        import miniupnpc
        description_url = discover_default_gateway_igd(gateway)
        if not description_url:
            result["status"] = "No UPnP response from the default gateway"
            return result

        upnp = miniupnpc.UPnP()
        upnp.selectigd(description_url)
        if validate_ipv4(upnp.lanaddr) != local_ip:
            result["status"] = "UPnP LAN interface did not match the Pi"
            logger.warning("UPnP interface did not match the Pi's active LAN address.")
            return result

        if not upnp.externalipaddress():
            result["status"] = "Router did not provide an external IPv4 address"
            return result

        for external_port in SSH_EXTERNAL_PORT_CANDIDATES:
            existing = upnp.getspecificportmapping(external_port, "TCP")

            if existing:
                existing_client = existing[0]
                existing_internal_port = existing[1]
                existing_description = existing[2] if len(existing) > 2 else ""

                # The mapping is already correct for the current Pi address.
                if (
                    existing_client == local_ip
                    and int(existing_internal_port) == SSH_INTERNAL_PORT
                ):
                    return {
                        "success": True,
                        "external_port": external_port,
                        "status": "Existing SSH mapping confirmed"
                    }

                # Only move a stale mapping that this application created.
                # Never delete or overwrite another device's port mapping.
                if (
                    refresh_existing
                    and existing_description == UPNP_DESCRIPTION
                    and int(existing_internal_port) == SSH_INTERNAL_PORT
                ):
                    old_client = existing_client
                    old_internal_port = int(existing_internal_port)

                    try:
                        deleted = upnp.deleteportmapping(external_port, "TCP")
                    except Exception:
                        deleted = False

                    if deleted:
                        try:
                            added = upnp.addportmapping(
                                external_port, "TCP", local_ip, SSH_INTERNAL_PORT,
                                UPNP_DESCRIPTION, "", 0
                            )
                        except Exception:
                            added = False

                        if added:
                            logger.info(
                                "UPnP SSH mapping moved to the new LAN address on external TCP port %d.",
                                external_port
                            )
                            return {
                                "success": True,
                                "external_port": external_port,
                                "status": "Existing SSH mapping updated for the new private IP"
                            }

                        # Best-effort rollback if the refresh fails.
                        try:
                            upnp.addportmapping(
                                external_port, "TCP", old_client, old_internal_port,
                                UPNP_DESCRIPTION, "", 0
                            )
                        except Exception:
                            pass

                # This port is occupied by a mapping we must not alter.
                continue

            # No mapping occupies this candidate; try to create one for the Pi.
            try:
                added = upnp.addportmapping(
                    external_port, "TCP", local_ip, SSH_INTERNAL_PORT,
                    UPNP_DESCRIPTION, "", 0
                )
            except Exception:
                added = False

            if added:
                logger.info("UPnP SSH mapping created on external TCP port %d.", external_port)
                return {
                    "success": True,
                    "external_port": external_port,
                    "status": (
                        "SSH mapping created for the new private IP"
                        if refresh_existing
                        else "SSH mapping created"
                    )
                }

        result["status"] = "No available external TCP port could be mapped"
        return result

    except ImportError:
        result["status"] = "miniupnpc package is not installed"
        logger.error("UPnP dependency missing; install miniupnpc.")
        return result
    except Exception:
        # Keep raw exception details out of logs and Telegram messages.
        result["status"] = "UPnP setup failed"
        logger.warning("UPnP setup failed; IP monitoring will continue.")
        return result



# ============================================================
# 8. DUCKDNS CONFIGURATION AND UPDATE
# ============================================================

def get_validated_subdomain():
    """Accept either the bare DuckDNS subdomain or its full hostname."""
    subdomain = DUCKDNS_SUBDOMAIN

    if subdomain.lower().endswith(".duckdns.org"):
        subdomain = subdomain[:-len(".duckdns.org")]

    if not re.fullmatch(
        r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?",
        subdomain
    ):
        return None

    return subdomain


def update_duckdns(public_ip):
    """Tell DuckDNS to point the configured hostname at the current public IPv4."""
    subdomain = get_validated_subdomain()

    if not subdomain or not DUCKDNS_TOKEN:
        return False, "invalid_config"

    if not validate_ipv4(public_ip):
        return False, "invalid_ip"

    params = {
        "domains": subdomain,
        "token": DUCKDNS_TOKEN,
        "ip": public_ip
    }

    try:
        response = requests.get(
            DUCKDNS_URL,
            params=params,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False
        )

        if response.status_code != 200:
            return False, "http_error"

        result = response.text.strip()

        if result == "OK":
            return True, "updated"
        if result == "KO":
            return False, "rejected"

        return False, "unexpected_response"

    except requests.RequestException:
        # Do not log raw exceptions; request URLs can contain credentials.
        return False, "network_error"


def update_duckdns_with_retry(public_ip):
    """Retry a failed DuckDNS update three times, with a short delay."""
    for attempt in range(1, DUCKDNS_RETRIES + 1):
        success, status = update_duckdns(public_ip)

        if success:
            logger.info("DuckDNS update successful.")
            return True

        logger.warning(
            "DuckDNS update attempt %d/%d failed. Reason: %s",
            attempt,
            DUCKDNS_RETRIES,
            status
        )

        if attempt < DUCKDNS_RETRIES:
            time.sleep(5)

    return False


# ============================================================
# 9. TELEGRAM NOTIFICATION
# ============================================================

def send_telegram_alert(message):

    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return False

    if len(message) > 4096:
        return False

    url = (
        f"{TELEGRAM_API}/bot"
        f"{TELEGRAM_BOT_TOKEN}/sendMessage"
    )

    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": message
    }

    try:
        response = requests.post(
            url,
            json=payload,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False
        )

        if response.status_code != 200:
            return False

        try:
            result = response.json()
        except ValueError:
            return False

        return (
            isinstance(result, dict)
            and result.get("ok") is True
        )

    except requests.RequestException:
        # Never log or return the raw exception.
        return False


# ============================================================
# 9. EMERGENCY ALERT MANAGEMENT
# ============================================================

def send_status_alert(title, description):

    private_ip = get_private_ip() or "Unavailable"
    hostname = get_hostname()

    public_ip = (
        load_json(STATE_FILE, {}).get("public_ip")
        or "Unavailable"
    )

    message = (
        f"Raspberry Pi IP Monitor\n\n"
        f"{title}\n\n"
        f"{description}\n\n"
        f"Hostname: {hostname}\n"
        f"Private IP: {private_ip}\n"
        f"Public IP: {public_ip}\n"
        f"Time: {current_timestamp()}"
    )

    return send_telegram_alert(message)

def format_outage_duration(started_at):

    try:
        start = datetime.fromisoformat(started_at)
        end = datetime.now().astimezone()

        seconds = max(
            0,
            int((end - start).total_seconds())
        )

        hours, remainder = divmod(seconds, 3600)
        minutes, seconds = divmod(remainder, 60)

        parts = []

        if hours:
            parts.append(f"{hours} hour(s)")

        if minutes:
            parts.append(f"{minutes} minute(s)")

        if not parts:
            parts.append(f"{seconds} second(s)")

        return ", ".join(parts)

    except (TypeError, ValueError):
        return "Unavailable"


def _handle_internet_status(is_online, diagnosis):

    state = load_json(STATE_FILE, {})

    outage_active = state.get("internet_outage", False)
    recovery_pending = state.get(
        "internet_recovery_pending", False
    )

    if not is_online:

        if not outage_active:

            started_at = current_timestamp()

            state["internet_outage"] = True
            state["internet_outage_started_at"] = started_at
            state["internet_outage_reason"] = diagnosis
            state["internet_recovery_pending"] = False

            history = load_json(
                CONNECTIVITY_HISTORY_FILE, []
            )

            history.append({
                "event": "internet_outage_detected",
                "timestamp": started_at,
                "likely_cause": diagnosis
            })

            save_json(CONNECTIVITY_HISTORY_FILE, history)

            logger.error("INTERNET OUTAGE DETECTED.")
            logger.error("Likely cause: %s", diagnosis)
            monitoring_wakeup.set()

        elif state.get("internet_outage_reason") != diagnosis:

            state["internet_outage_reason"] = diagnosis

            logger.warning(
                "Internet outage diagnosis changed: %s",
                diagnosis
            )

        save_json(STATE_FILE, state)
        return

    if outage_active or recovery_pending:

        started_at = state.get(
            "internet_outage_started_at",
            current_timestamp()
        )

        previous_reason = state.get(
            "internet_outage_reason",
            "Cause could not be determined."
        )

        duration = format_outage_duration(started_at)

        message = (
            "Raspberry Pi IP Monitor\n\n"
            "INTERNET CONNECTION RESTORED\n\n"
            f"Outage started: {started_at}\n"
            f"Recovery time: {current_timestamp()}\n"
            f"Outage duration: {duration}\n\n"
            f"Likely cause: {previous_reason}\n\n"
            f"Hostname: {get_hostname()}\n"
            f"Private IPv4: {get_private_ip() or 'Unavailable'}\n"
            f"Public IP: {get_public_ip() or 'Unavailable'}\n"
        )

        if send_telegram_alert(message):

            history = load_json(
                CONNECTIVITY_HISTORY_FILE, []
            )

            history.append({
                "event": "internet_restored",
                "timestamp": current_timestamp(),
                "outage_started_at": started_at,
                "outage_duration": duration,
                "likely_cause": previous_reason
            })

            save_json(CONNECTIVITY_HISTORY_FILE, history)

            state["internet_outage"] = False
            state["internet_recovery_pending"] = False

            state.pop("internet_outage_started_at", None)
            state.pop("internet_outage_reason", None)

            logger.info(
                "Internet restored. Telegram notification delivered."
            )

        else:

            state["internet_outage"] = False
            state["internet_recovery_pending"] = True

            logger.warning(
                "Internet restored, but Telegram delivery failed."
            )

        save_json(STATE_FILE, state)
        monitoring_wakeup.set()


def handle_internet_status(is_online, diagnosis):
    # Prevent concurrent state.json updates from overwriting each other.
    with STATE_LOCK:
        return _handle_internet_status(is_online, diagnosis)


def manage_alert(alert_key, condition_active, title):

    alert_states = load_json(ALERT_FILE, {})

    previous_state = alert_states.get(alert_key, False)

    if condition_active and not previous_state:

        success = send_status_alert(
            title,
            "The issue has been detected."
        )

        if success:
            alert_states[alert_key] = True
            save_json(ALERT_FILE, alert_states)
            logger.warning("Emergency notification delivered.")
        else:
            logger.warning("Emergency notification delivery failed.")

    elif not condition_active and previous_state:

        success = send_status_alert(
            f"{title} - RECOVERED",
            "The issue has been resolved."
        )

        if success:
            alert_states[alert_key] = False
            save_json(ALERT_FILE, alert_states)
            logger.info("Recovery notification delivered.")
        else:
            logger.warning("Recovery notification delivery failed.")


# ============================================================
# 10. IP HISTORY MANAGEMENT
# ============================================================

def _record_ip_changes(public_ip, private_ip):
    """
    Record public/private IPv4 changes and notify Telegram once per
    successfully delivered change notification.

    The first successful run establishes a baseline and does not send
    an IP-change notification.
    """
    state = load_json(STATE_FILE, {})
    previous_public_ip = state.get("public_ip")
    previous_private_ip = state.get("private_ip")

    # Record actual address changes in history.
    public_changed = (
        previous_public_ip is not None
        and previous_public_ip != public_ip
    )
    private_changed = (
        private_ip is not None
        and previous_private_ip is not None
        and previous_private_ip != private_ip
    )

    if public_changed or private_changed:
        history = load_json(HISTORY_FILE, [])
        history.append({
            "timestamp": current_timestamp(),
            "previous_public_ip": previous_public_ip,
            "current_public_ip": public_ip,
            "previous_private_ip": previous_private_ip,
            "current_private_ip": private_ip
        })

        if not save_json(HISTORY_FILE, history):
            return False

    # Establish the initial baseline without reporting it as a change.
    if previous_public_ip is None:
        state["last_notified_public_ip"] = public_ip

    if private_ip is not None and previous_private_ip is None:
        state["last_notified_private_ip"] = private_ip

    # Compare against the last successfully notified addresses. If
    # Telegram is temporarily unavailable, the notification is retried
    # during the next monitoring cycle instead of being silently lost.
    last_notified_public_ip = state.get(
        "last_notified_public_ip",
        previous_public_ip
    )
    last_notified_private_ip = state.get(
        "last_notified_private_ip",
        previous_private_ip
    )

    public_notification_change = (
        last_notified_public_ip is not None
        and last_notified_public_ip != public_ip
    )
    private_notification_change = (
        private_ip is not None
        and last_notified_private_ip is not None
        and last_notified_private_ip != private_ip
    )

    if public_notification_change or private_notification_change:
        hostname = get_hostname()
        changes = ["IP ADDRESS CHANGE DETECTED"]

        if public_notification_change:
            changes.extend([
                "",
                "Public IPv4 changed:",
                f"Previous: {last_notified_public_ip}",
                f"Current: {public_ip}"
            ])

        if private_notification_change:
            # Refresh UPnP whenever the Pi's private address changes.
            # This also creates a mapping if the new address has no mapping.
            upnp_result = configure_upnp_ssh(
                local_ip=private_ip,
                refresh_existing=True
            )

            changes.extend([
                "",
                "Private IPv4 changed:",
                f"Previous: {last_notified_private_ip}",
                f"Current: {private_ip}",
                "",
                "SSH UPnP:",
                upnp_result["status"],
                f"External SSH port: {upnp_result['external_port'] or 'Unavailable'}",
                f"SSH destination: {private_ip}:{SSH_INTERNAL_PORT}"
            ])

            if upnp_result["success"]:
                logger.info(
                    "UPnP SSH mapping is ready after private IP change (external TCP port %s).",
                    upnp_result["external_port"]
                )
            else:
                logger.warning(
                    "UPnP refresh failed after private IP change: %s",
                    upnp_result["status"]
                )

        changes.extend([
            "",
            f"Hostname: {hostname}",
            f"Time: {current_timestamp()}"
        ])

        if send_telegram_alert("\n".join(changes)):
            if public_notification_change:
                state["last_notified_public_ip"] = public_ip
            if private_notification_change:
                state["last_notified_private_ip"] = private_ip
            logger.info("IP-change notification delivered.")
        else:
            logger.warning(
                "IP-change notification failed; it will be retried."
            )

    if public_changed:
        logger.info("Public IPv4 address changed.")
    if private_changed:
        logger.info("Private IPv4 address changed.")

    state["public_ip"] = public_ip
    if private_ip is not None:
        state["private_ip"] = private_ip
    state["last_updated"] = current_timestamp()

    return save_json(STATE_FILE, state)


def record_ip_changes(public_ip, private_ip):
    # Prevent concurrent state.json updates from overwriting each other.
    with STATE_LOCK:
        return _record_ip_changes(public_ip, private_ip)


# ============================================================
# 11. MAIN MONITORING CYCLE
# ============================================================

def monitoring_cycle():

    logger.info("Starting IP monitoring cycle.")

    public_ip = get_public_ip()

    if not public_ip:
        logger.error("Unable to retrieve public IPv4 address.")

        manage_alert(
            "public_ip_failure",
            True,
            "PUBLIC IP DETECTION FAILURE"
        )

        return

    manage_alert(
        "public_ip_failure",
        False,
        "PUBLIC IP DETECTION FAILURE"
    )

    private_ip = get_private_ip()

    logger.info("Public IPv4 retrieved successfully.")

    if private_ip:
        logger.info("Private IPv4 retrieved successfully.")
    else:
        logger.warning("Unable to determine the outbound private IPv4.")

    if not record_ip_changes(public_ip, private_ip):
        logger.error("Unable to save IP monitoring state.")
        return

    # Keep DuckDNS synchronized with the public IPv4 address.
    # A failed update is retried on the next monitoring cycle as well.
    duckdns_success = update_duckdns_with_retry(public_ip)

    manage_alert(
        "duckdns_failure",
        not duckdns_success,
        "DUCKDNS UPDATE FAILURE"
    )

    if duckdns_success:
        logger.info("IP monitoring cycle completed successfully.")
    else:
        logger.error("DuckDNS update failed after all retries.")


def connectivity_monitor():

    logger.info(
        "Connectivity monitor started. Check interval: %d seconds.",
        CONNECTIVITY_CHECK_INTERVAL
    )

    while True:

        try:
            internet_online, diagnosis = check_internet_connectivity()

            handle_internet_status(
                internet_online,
                diagnosis
            )

        except Exception:
            # Do not log exception details; they may expose request data.
            logger.error("Unexpected connectivity monitoring failure.")

        time.sleep(CONNECTIVITY_CHECK_INTERVAL)


# ============================================================
# 12. APPLICATION STARTUP
# ============================================================

def validate_configuration():

    if not get_validated_subdomain():
        logger.error("Invalid or missing DuckDNS subdomain configuration.")
        return False

    if not DUCKDNS_TOKEN:
        logger.error("DuckDNS token is not configured.")
        return False

    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        logger.error("Telegram configuration is incomplete.")
        return False

    return True


def send_startup_notification(upnp_result):

    public_ip = get_public_ip() or "Unavailable"
    private_ip = get_private_ip() or "Unavailable"
    hostname = get_hostname()
    duckdns_subdomain = get_validated_subdomain()

    message = (
        "Raspberry Pi IP Monitor\n\n"
        "Agent started successfully.\n\n"
        f"Hostname: {hostname}\n"
        f"Private IPv4: {private_ip}\n"
        f"Public IPv4: {public_ip}\n"
        f"DuckDNS: {duckdns_subdomain}.duckdns.org\n"
        f"SSH UPnP: {upnp_result['status']}\n"
        f"External SSH port: {upnp_result['external_port'] or 'Unavailable'}\n"
        f"SSH destination: {private_ip}:{SSH_INTERNAL_PORT}\n"
        f"Monitoring interval: {CHECK_INTERVAL} seconds\n"
        f"Time: {current_timestamp()}"
    )

    if send_telegram_alert(message):
        logger.info("Startup notification delivered.")
    else:
        logger.warning("Startup notification delivery failed.")


def main():

    logger.info("======================================")
    logger.info("Public IP Monitoring Agent starting.")
    logger.info("Hostname: %s", get_hostname())
    logger.info("======================================")

    if not validate_configuration():
        logger.error("Application configuration validation failed.")
        return

    upnp_result = configure_upnp_ssh()
    send_startup_notification(upnp_result)

    # Connectivity monitoring runs independently every 2 seconds.
    connectivity_thread = threading.Thread(
        target=connectivity_monitor,
        name="ConnectivityMonitor",
        daemon=True
    )
    connectivity_thread.start()

    while True:

        # Clear before reading state so a concurrent state transition
        # can wake this loop without being lost.
        monitoring_wakeup.clear()
        state = load_json(STATE_FILE, {})

        if state.get("internet_outage", False):
            logger.warning(
                "Internet outage is active. IP monitoring is paused."
            )
            wait_interval = OUTAGE_RETRY_INTERVAL

        else:
            try:
                monitoring_cycle()
            except Exception:
                # Do not print exception text or traceback.
                logger.error("Unexpected IP monitoring cycle failure.")

            state = load_json(STATE_FILE, {})

            if (
                state.get("internet_outage", False)
                or state.get("internet_recovery_pending", False)
            ):
                wait_interval = OUTAGE_RETRY_INTERVAL
            else:
                wait_interval = CHECK_INTERVAL

        logger.info(
            "Next main monitoring cycle check in %d seconds.",
            wait_interval
        )

        # The connectivity thread can wake this wait immediately when
        # an outage or recovery is detected.
        monitoring_wakeup.wait(timeout=wait_interval)


# ============================================================
# 13. ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()
