import ipaddress
import socket
import ssl
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from datetime import datetime, timezone
from urllib.parse import urlparse
from requests_toolbelt.adapters import host_header_ssl


def is_safe_url(url):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname

    if not hostname:
        return False, "Некорректный адрес сайта."

    try:
        addr_info = socket.getaddrinfo(hostname, None)
    except (socket.gaierror, UnicodeError):
        return False, "Домен не найден."

    valid_ips = []
    for family, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue

        # 100.64.0.0/10
        is_cgnat = ip_obj.version == 4 and ipaddress.ip_address(ip_str) in ipaddress.ip_network("100.64.0.0/10")

        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or is_cgnat
        ):
            return False, "Запросы к локальной/приватной сети запрещены."

        valid_ips.append(ip_str)

    if not valid_ips:
        return False, "Не удалось определить IP-адрес."

    ipv4_ips = [ip for ip in valid_ips if ":" not in ip]
    chosen_ip = ipv4_ips[0] if ipv4_ips else valid_ips[0]

    return True, chosen_ip


def check_site_availability(url, checked_ip):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname

    try:
        port = parsed.port
    except ValueError:
        return None, "Некорректный порт в адресе."

    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""

    if ":" in checked_ip:
        ip_netloc = f"[{checked_ip}]"
    else:
        ip_netloc = checked_ip

    if port:
        ip_netloc = f"{ip_netloc}:{port}"

    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) UptimeGuard/1.0", "Host": hostname}

    with requests.Session() as session:
        session.mount("https://", host_header_ssl.HostHeaderSSLAdapter())

        target_url = f"https://{ip_netloc}{path}{query}"
        try:
            response = session.get(
                target_url,
                headers=headers,
                timeout=5,
                allow_redirects=False,
                verify=False,
            )
            return response, None
        except requests.exceptions.SSLError as e:
            return None, f"SSL Error: {str(e)}"
        except requests.exceptions.RequestException:
            target_url = f"http://{ip_netloc}{path}{query}"
            try:
                response = session.get(
                    target_url,
                    headers=headers,
                    timeout=5,
                    allow_redirects=False,
                    verify="/etc/ssl/certs/ca-certificates.crt",
                )
                return response, None
            except Exception as e:
                return None, str(e)


def check_ssl_expiry(checked_ip, hostname, port=443):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((checked_ip, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry_str = cert["notAfter"]
                expiry_date = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (expiry_date - datetime.now(timezone.utc)).days
                return days_left, None
    except ssl.SSLCertVerificationError as e:
        return None, f"Certificate invalid: {str(e)}"
    except Exception as e:
        return None, str(e)


def check_keyword_in_response(response, keyword):
    if not keyword:
        return True
    if response is None:
        return False

    content_type = response.headers.get("Content-Type", "").lower()
    binary_types = ("image/", "video/", "audio/", "application/pdf", "application/zip", "application/octet-stream")
    if any(t in content_type for t in binary_types):
        return False

    try:
        raw_chunk = response.content[:512_000]
        encoding = response.encoding or response.apparent_encoding or "utf-8"
        text = raw_chunk.decode(encoding, errors="replace")

        return keyword.strip().casefold() in text.casefold()
    except Exception as e:
        print(f"Keyword check error: {e}")
        return False
