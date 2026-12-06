# Imports
from urllib.parse import urlsplit
from pathlib import Path
import platform
import socket
import subprocess
import re
import urllib.request
import urllib.error
import json
from datetime import datetime
import ipaddress


# Function definitions

def validate_ip(address):
    try:
        ipaddress.IPv4Address(address)
        return True

    except ipaddress.AddressValueError:
        return False


def validate_domain(domain):
    if len(domain) > 253:
        return False

    pattern = (
        r"^(?=.{1,253}$)"
        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
        r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
    )

    return re.fullmatch(pattern, domain) is not None


def validate_port(value):
    try:
        port = int(value)
        return 1 <= port <= 65535

    except ValueError:
        return False


def validate_https_url(url):
    try:
        parts = urlsplit(url)

        return (
            parts.scheme.lower() == "https"
            and parts.hostname is not None
            and not any(character.isspace() for character in url)
        )

    except ValueError:
        return False


def get_default_gateways():
    command = (
        "Get-NetIPConfiguration | "
        "Where-Object { $_.IPv4DefaultGateway -ne $null } | "
        "Select-Object InterfaceAlias, "
        "@{Name='Gateway'; Expression={$_.IPv4DefaultGateway.NextHop}} | "
        "ConvertTo-Json -Compress"
    )
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            timeout=15
        )

    except subprocess.TimeoutExpired:
        print("[WARNING] Gateway discovery exceeded 15 seconds.")
        return []

    except OSError as error:
        print(f"[WARNING] Could not start PowerShell: {error}")
        return []

    if result.returncode != 0:
        print(f"[FAIL] Could not retrieve gateways: {result.stderr.strip()}")
        return []

    if not result.stdout.strip():
        return []

    try:
        gateways = json.loads(result.stdout)

    except json.JSONDecodeError:
        print("[WARNING] PowerShell returned unreadable gateway data.")
        return []

    if isinstance(gateways, dict):
        gateways = [gateways]

    return gateways


def check_ping(target):
    print(f"\nChecking ping connectivity to {target}...")

    try:
        result = subprocess.run(
            ["ping", "-n", "4", "-w", "1000", target],
            capture_output=True,
            text=True,
            timeout=10
        )

    except subprocess.TimeoutExpired:
        print("[FAIL] Ping exceeded the 10-second time limit.")
        return False

    except OSError as error:
        print(f"[FAIL] Could not run ping: {error}")
        return False

    print(result.stdout)

    match = re.search(r"\((\d+)% loss\)", result.stdout)

    if match:
        packet_loss = int(match.group(1))
        print(f"Packet loss: {packet_loss}%")

        if packet_loss == 0 and result.returncode == 0:
            print("[PASS] All four ping requests received replies.")
            return True

        elif packet_loss == 100:
            print("[FAIL] No ping replies received.")
            return False

        else:
            print("[WARNING] Partial packet loss or ping error detected.")
            return False

    else:
        print("[UNKNOWN] Could not determine packet loss.")
        print(f"Ping exit code: {result.returncode}")
        return False


def check_dns(domain):
    print("\nChecking DNS resolution...")

    try:
        ip_address = socket.gethostbyname(domain)
        print(f"[PASS] {domain} resolved successfully.")
        print(f"IP Address: {ip_address}")
        return True

    except socket.gaierror:
        print(f"[FAIL] Could not resolve {domain}.")
        return False


def check_https(url):
    print("\nChecking HTTPS connectivity...")

    try:
        response = urllib.request.urlopen(url, timeout=5)

        print(f"[PASS] HTTPS connection to {url} succeeded.")
        print(f"HTTP status code: {response.status}")

        response.close()
        return True

    except urllib.error.HTTPError as error:
        print(f"[WARNING] Website returned HTTP {error.code}.")
        return False

    except urllib.error.URLError as error:
        print(f"[FAIL] HTTPS connection failed: {error.reason}")
        return False

    except TimeoutError:
        print("[FAIL] HTTPS connection timed out.")
        return False


def check_tcp_port(host, port):
    print(f"\nChecking TCP connectivity to {host}:{port}...")

    try:
        with socket.create_connection((host, port), timeout=5):
            print(f"[PASS] TCP connection to {host}:{port} succeeded.")
            return True

    except socket.timeout:
        print(f"[FAIL] TCP connection to {host}:{port} timed out.")
        return False

    except ConnectionRefusedError:
        print(f"[FAIL] TCP connection to {host}:{port} was refused.")
        return False

    except socket.gaierror:
        print(f"[FAIL] Could not resolve {host}.")
        return False

    except OSError as error:
        print(f"[FAIL] TCP connection failed: {error}")
        return False


def diagnose_network(ping_ok, dns_ok, https_ok, tcp_ok, tcp_host, tcp_port):
    if ping_ok and dns_ok and https_ok:
        recommendation = "All three network checks passed."

    elif ping_ok and dns_ok and not https_ok:
        recommendation = "Investigate HTTPS, firewall, proxy, or TLS issues."

    elif ping_ok and not dns_ok:
        recommendation = "Investigate DNS configuration and name resolution."

    elif not ping_ok and dns_ok and https_ok:
        recommendation = "Investigate ICMP filtering or ping connectivity."

    elif not ping_ok and not dns_ok:
        recommendation = "Investigate network connectivity and DNS settings."

    else:
        recommendation = "Investigate multiple network test failures."

    if tcp_ok:
        recommendation += (
            f" TCP connection to {tcp_host}:{tcp_port} succeeded."
        )
    else:
        recommendation += (
            f" TCP connection to {tcp_host}:{tcp_port} failed. "
            "Check that the service is running, the host and port are correct, "
            "and firewall rules allow the connection."
        )

    print("\n--- TROUBLESHOOTING SUMMARY ---")
    print(recommendation)

    return recommendation


def save_report(ping_ok, dns_ok, https_ok, recommendation, ping_target,
                dns_domain, https_url, gateway_results, tcp_host, tcp_port,
                tcp_ok):
    report = {
        "timestamp": datetime.now().astimezone().isoformat(),
        "computer_name": socket.gethostname(),
        "operating_system": platform.system(),

        "tests": {
            "gateways": gateway_results,
            "ping": {
                "destination": ping_target,
                "status": "PASS" if ping_ok else "NOT_PASS"
            },
            "dns": {
                "destination": dns_domain,
                "status": "PASS" if dns_ok else "FAIL"
            },
            "https": {
                "destination": https_url,
                "status": "PASS" if https_ok else "FAIL"
            },
            "tcp": {
                "destination": tcp_host,
                "port": tcp_port,
                "status": "PASS" if tcp_ok else "FAIL"
            }
        },

        "recommendation": recommendation
    }

    report_path = Path(__file__).resolve().parent / "diagnostic_report.json"

    try:
        with report_path.open("w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)

    except OSError as error:
        print(f"\n[FAIL] Could not save the report: {error}")
        return

    print(f"\n[INFO] Diagnostic report saved to: {report_path}")


def main():
    # Banner and computer information
    print("================================")
    print("  IT NETWORK DIAGNOSTIC TOOL")
    print("================================")

    computer_name = socket.gethostname()
    operating_system = platform.system()
    os_version = platform.release()

    print(f"Computer Name: {computer_name}")
    print(f"Operating System: {operating_system}")
    print(f"OS Version: {os_version}")

    print("\nInitial system check complete!")

    # Prompts and gateway checks
    while True:
        ping_target = input(
            "\nEnter an IPv4 address to ping (press Enter for 1.1.1.1): "
        ).strip()

        if not ping_target:
            ping_target = "1.1.1.1"

        if validate_ip(ping_target):
            break

        print("[ERROR] Invalid IPv4 address. Please try again.")

    gateways = get_default_gateways()
    gateway_results = []

    for gateway in gateways:
        interface = gateway["InterfaceAlias"]
        address = gateway["Gateway"]

        print(f"\n--- Gateway check: {interface} ---")
        gateway_ok = check_ping(address)

        gateway_results.append({
            "interface": interface,
            "destination": address,
            "status": "PASS" if gateway_ok else "NOT_PASS"
        })

    if not gateways:
        print("[WARNING] No gateway checks were performed.")

    while True:
        dns_domain = input(
            "\nEnter a domain to resolve (press Enter for google.com): "
        ).strip()

        if not dns_domain:
            dns_domain = "google.com"

        if validate_domain(dns_domain):
            break

        print("[ERROR] Invalid domain. Enter a name such as example.com.")

    while True:
        https_url = input(
            "\nEnter an HTTPS URL (press Enter for https://www.python.org): "
        ).strip()

        if not https_url:
            https_url = "https://www.python.org"

        if validate_https_url(https_url):
            break

        print("[ERROR] Enter an HTTPS URL such as https://www.python.org.")

    while True:
        tcp_host = input(
            "\nEnter a TCP host (press Enter for 127.0.0.1): "
        ).strip()

        if not tcp_host:
            tcp_host = "127.0.0.1"

        if validate_ip(tcp_host) or validate_domain(tcp_host):
            break

        print("[ERROR] Enter an IPv4 address or domain, without a URL scheme.")

    while True:
        port_input = input(
            "\nEnter a TCP port (press Enter for 8000): "
        ).strip()

        if not port_input:
            port_input = "8000"

        if validate_port(port_input):
            tcp_port = int(port_input)
            break

        print("[ERROR] Enter a whole number from 1 to 65535.")

    # Other checks
    ping_ok = check_ping(ping_target)
    dns_ok = check_dns(dns_domain)
    https_ok = check_https(https_url)
    tcp_ok = check_tcp_port(tcp_host, tcp_port)

    # Summary and report
    recommendation = diagnose_network(
        ping_ok, dns_ok, https_ok, tcp_ok, tcp_host, tcp_port
    )
    save_report(ping_ok, dns_ok, https_ok, recommendation, ping_target,
                dns_domain, https_url, gateway_results, tcp_host, tcp_port,
                tcp_ok)


if __name__ == "__main__":
    main()
