import ipaddress
import socket
import ssl
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from urllib.parse import urljoin, urlparse

import requests

MAX_BODY_BYTES = 512_000
MAX_BODY_SECONDS = 10
ALLOWED_PORTS = {80, 443, 8080, 8443}

MAX_REDIRECTS = 5
REDIRECT_BUDGET_SECONDS = 15
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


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


def _drop_body(response):
    """Тело промежуточного 3xx не нужно: закрываем соединение и обнуляем буфер."""
    response.close()
    response._content = b""
    response._content_consumed = True


def classify_request_exception(exc: BaseException) -> tuple[str, str]:
    chain: list[BaseException] = []
    seen: set[int] = set()
    cur: BaseException | None = exc
    for _ in range(8):
        if cur is None or id(cur) in seen:
            break
        seen.add(id(cur))
        chain.append(cur)
        nxt = getattr(cur, "reason", None)
        if not isinstance(nxt, BaseException):
            nxt = next(
                (a for a in getattr(cur, "args", ()) if isinstance(a, BaseException)),
                None,
            )
        cur = nxt

    for node in reversed(chain):
        if isinstance(node, ssl.SSLCertVerificationError):
            msg = getattr(node, "verify_message", str(node))
            return "ssl_error", f"certificate invalid: {msg}"
        if type(node).__name__ == "NameResolutionError":
            return "dns_error", "domain not found"
        if type(node).__name__ == "NewConnectionError":
            tail = str(node).rsplit(":", 1)[-1].strip()
            return "connection_refused", tail or "connection refused"
        if type(node).__name__ == "ConnectTimeoutError":
            return "connect_timeout", "connect timeout"

    if isinstance(exc, requests.exceptions.SSLError):
        return "ssl_error", str(exc)[:300]
    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return "connect_timeout", "connect timeout"
    if isinstance(exc, requests.exceptions.ReadTimeout):
        return "read_timeout", "read timeout"
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "connection_error", str(exc)[:300]
    if isinstance(exc, requests.exceptions.RequestException):
        return "connection_error", str(exc)[:300]

    return "unknown_error", str(exc)[:300]


def fetch_with_safe_redirects(url, checked_ip, max_redirects=MAX_REDIRECTS, budget_seconds=REDIRECT_BUDGET_SECONDS):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    deadline = time.monotonic() + budget_seconds
    visited = set()
    history = []
    current_url = url
    current_ip = checked_ip
    hop = 0

    with requests.Session() as session:
        while True:
            parsed = urlparse(current_url)
            hostname = parsed.hostname
            if not hostname:
                return None, "redirect_invalid", f"Нет хоста в URL: {current_url}"
            try:
                port = parsed.port
            except ValueError:
                return None, "redirect_invalid", f"Некорректный порт: {current_url}"

            netloc = hostname if port is None else f"{hostname}:{port}"
            path = parsed.path or "/"
            query = f"?{parsed.query}" if parsed.query else ""
            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) UptimeGuard/1.0",
                "Host": netloc,
            }

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, "timeout/connection_error", f"Бюджет {budget_seconds}с исчерпан на хопе {hop}"
            timeout = (min(3, remaining), min(5, remaining))

            schemes = ("https", "http") if hop == 0 else (parsed.scheme,)

            response = None
            error_reason = None
            error_detail = None
            with _pinned_dns(hostname, current_ip):
                for scheme in schemes:
                    try:
                        response = session.get(
                            f"{scheme}://{netloc}{path}{query}",
                            headers=headers,
                            timeout=timeout,
                            allow_redirects=False,
                            stream=True,
                        )
                        break
                    except requests.exceptions.RequestException as e:
                        error_reason, error_detail = classify_request_exception(e)

            if response is None:
                return None, error_reason or "connection_error", error_detail or "нет ответа"

            visited.add(response.url)
            status = response.status_code
            location = response.headers.get("Location")

            if status not in REDIRECT_STATUSES or not location:
                _read_limited_body(response)
                response.history = history
                original_scheme = urlparse(url).scheme
                final_scheme = urlparse(response.url).scheme
                if original_scheme == "https" and final_scheme == "http":
                    return response, "https_downgrade", f"Redirected to plaintext: {response.url}"
                return response, None, None

            _drop_body(response)
            history.append(response)

            if hop >= max_redirects:
                return None, "too_many_redirects", f"Лимит {max_redirects} редиректов, стоп на {response.url}"

            next_url = urljoin(response.url, location)
            if urlparse(next_url).scheme not in ("http", "https"):
                return None, "redirect_invalid", f"Схема редиректа не http(s): {location}"
            if next_url in visited:
                return None, "redirect_loop", f"Петля: {next_url}"

            safe, data = is_safe_url(next_url)
            if not safe:
                return None, "redirect_blocked", f"{next_url} -> {data}"

            current_url = next_url
            current_ip = data
            hop += 1


def check_ssl_expiry(checked_ip, hostname, port=443):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((checked_ip, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry_str = cert["notAfter"]
                expiry_date = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
                days_left = (expiry_date - datetime.now(UTC)).days
                return days_left, None
    except ssl.SSLCertVerificationError as e:
        return None, f"Certificate invalid: {e!s}"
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
