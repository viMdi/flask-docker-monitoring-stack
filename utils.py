import ipaddress
import socket
import ssl
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

MAX_BODY_BYTES = 512_000
MAX_BODY_SECONDS = 10
ALLOWED_PORTS = {80, 443, 8080, 8443}


def is_safe_url(url):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        return False, "Некорректный адрес сайта."
    try:
        port = parsed.port
    except ValueError:
        return False, "Некорректный порт в адресе."
    if port is not None and port not in ALLOWED_PORTS:
        return False, "Разрешены только порты 80, 443, 8080, 8443."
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
        # ::ffff:127.0.0.1 -> проверяем как обычный IPv4
        if ip_obj.version == 6 and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        is_cgnat = ip_obj.version == 4 and ip_obj in ipaddress.ip_network("100.64.0.0/10")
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


@contextmanager
def _pinned_dns(hostname, ip):
    original = socket.getaddrinfo
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET

    def pinned(host, port, *args, **kwargs):
        if host == hostname:
            resolved_port = port or 0
            sockaddr = (ip, resolved_port, 0, 0) if family == socket.AF_INET6 else (ip, resolved_port)
            return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]
        return original(host, port, *args, **kwargs)

    socket.getaddrinfo = pinned
    try:
        yield
    finally:
        socket.getaddrinfo = original


def _read_limited_body(response):
    """Качаем не больше MAX_BODY_BYTES и не дольше MAX_BODY_SECONDS."""
    chunks = []
    total = 0
    deadline = time.monotonic() + MAX_BODY_SECONDS
    try:
        for chunk in response.iter_content(chunk_size=16_384):
            chunks.append(chunk)
            total += len(chunk)
            if total >= MAX_BODY_BYTES or time.monotonic() >= deadline:
                break
    finally:
        response.close()
    response._content = b"".join(chunks)[:MAX_BODY_BYTES]
    response._content_consumed = True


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
    netloc = hostname if port is None else f"{hostname}:{port}"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) UptimeGuard/1.0",
        "Host": netloc,
    }
    with _pinned_dns(hostname, checked_ip):
        with requests.Session() as session:
            try:
                response = session.get(
                    f"https://{netloc}{path}{query}",
                    headers=headers,
                    timeout=(3, 5),
                    allow_redirects=False,
                    stream=True,
                )
                _read_limited_body(response)
                return response, None
            except requests.exceptions.SSLError as e:
                return None, f"SSL Error: {str(e)}"
            except requests.exceptions.RequestException:
                try:
                    response = session.get(
                        f"http://{netloc}{path}{query}",
                        headers=headers,
                        timeout=(3, 5),
                        allow_redirects=False,
                        stream=True,
                    )
                    _read_limited_body(response)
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
    raw = response.content[:MAX_BODY_BYTES]
    encoding = response.encoding or "utf-8"
    try:
        text = raw.decode(encoding, errors="replace")
    except LookupError:
        text = raw.decode("utf-8", errors="replace")
    return keyword.strip().casefold() in text.casefold()
