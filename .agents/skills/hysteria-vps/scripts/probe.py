"""External Hysteria2 checks. No SSH, system proxy changes or inventory writes."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import ssl
import statistics
import subprocess
import tempfile
import time
from urllib.parse import urlencode

# Pinned official release assets. Update the version and hashes together.
VERSION = "2.14.1"
DIGESTS = {
    "darwin-arm64": "d2f91dcd20f87a18b7747c80b916cc43574ce8c3ac924ba80ecd104638208ddb",
    "darwin-amd64": "564abf867d35259e59d4101909973927ea2b1d5f9e7a64463a8f03f839eb574b",
    "linux-amd64": "365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115",
    "linux-arm64": "01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18",
}
CURL = ["curl", "-q", "--silent", "--noproxy", "", "--proto", "=https", "--fail"]
SIZE = 10_000_000


def get_client(explicit, directory):
    installed = explicit or shutil.which("hysteria")
    if installed:
        path = Path(installed).expanduser().resolve()
        if not path.is_file() or not os.access(path, os.X_OK):
            raise SystemExit("Клиент Hysteria2 не найден или не исполняемый.")
        return path
    cpu = platform.machine().lower()
    target = platform.system().lower() + "-" + {"x86_64": "amd64", "aarch64": "arm64"}.get(cpu, cpu)
    if target not in DIGESTS:
        raise SystemExit("Для этой платформы укажите --client.")
    path = Path(directory) / "hysteria"
    url = f"https://github.com/HyNetworks/hysteria/releases/download/app/v{VERSION}/hysteria-{target}"
    print(f"Загружаю Hysteria2 {VERSION} для {target} во временную папку…", flush=True)
    download = subprocess.run(CURL + ["-L", "--max-time", "75", "-o", str(path), url])
    if download.returncode or hashlib.sha256(path.read_bytes()).hexdigest() != DIGESTS[target]:
        raise SystemExit("Ошибка загрузки или проверки SHA-256. Клиент не запущен.")
    path.chmod(0o700)
    return path


def select(servers, target, profile):
    if target:
        def matches(s):
            names = [s["host"], s.get("name", "")] + [p["server"] for p in s.get("profiles", [])]
            return any(target.casefold() == n.casefold() for n in names)
        servers = [s for s in servers if matches(s)]
        if len(servers) != 1:
            raise SystemExit("Укажите один VPS из списка по точному IP или домену.")
    if not servers:
        raise SystemExit("Список серверов пуст.")
    groups = []
    for server in servers:
        profiles = server.get("profiles", [])
        if profile is not None:
            profiles = [p for p in profiles if p["name"] == profile]
            if len(profiles) != 1:
                raise SystemExit("Не найден однозначный профиль с этим именем.")
        groups.append((str(ipaddress.ip_address(server["host"])), profiles))
    return groups


def route(address):
    if platform.system() == "Darwin":
        cmd = ["route", "-n", "get", address]
    else:
        cmd = ["ip", "route", "get", address]
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=4).stdout
        match = re.search(rb"(?:interface:|dev)\s+([\w.:-]+)", out)
        if match:
            name = match[1].decode()
            return name + (" (возможен VPN)" if name.startswith(("utun", "tun", "tap", "wg", "ppp")) else "")
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "не определён"


def dns(host, expected):
    try:
        local = sorted({row[4][0] for row in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    except socket.gaierror:
        local = []
    if expected in local:
        return "OK " + ", ".join(local), True
    # A VPN may return a synthetic address. Compare with public DNS, but still
    # connect using the original hostname, exactly as the saved profile does.
    kind = "AAAA" if ":" in expected else "A"
    url = "https://dns.google/resolve?" + urlencode({"name": host, "type": kind})
    result = subprocess.run(CURL + ["--max-time", "6", url], capture_output=True)
    try:
        answers = json.loads(result.stdout).get("Answer", [])
        public = [a["data"] for a in answers if a["type"] == (28 if kind == "AAAA" else 1)]
    except (ValueError, KeyError, TypeError, AttributeError):
        public = []
    message = "локально " + (", ".join(local) or "нет адреса")
    if expected in public:
        return message + ", публичная запись совпала (возможен VPN)", bool(local)
    return message + ", публичная запись не подтверждена", False


def certificate(address, port, sni):
    # TCP is optional in Hysteria. The actual QUIC handshake also verifies TLS.
    try:
        with socket.create_connection((address, port), timeout=4) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=sni) as tls:
                expiry = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
                return "до " + time.strftime("%Y-%m-%d", time.gmtime(expiry))
    except ssl.SSLCertVerificationError:
        return "сертификат TCP не прошёл проверку"
    except OSError:
        return "TCP недоступен, проверяем TLS в QUIC"


def client_config(profile, listen, token):
    server = profile["server"]
    if ":" in server:
        server = "[" + str(ipaddress.IPv6Address(server.strip("[]"))) + "]"
    elif not re.fullmatch(r"[a-zA-Z0-9.-]+", server):
        raise ValueError()
    port = profile.get("port", 443)
    if type(port) is not int or not 1 <= port <= 65535 or not profile["auth"]:
        raise ValueError()
    cfg = {"server": f"{server}:{port}", "auth": profile["auth"],
           "tls": {"sni": profile.get("sni") or profile["server"], "insecure": False},
           "socks5": {"listen": listen, "username": "probe", "password": token, "disableUDP": True}}
    if profile.get("secret"):
        cfg["obfs"] = {"type": "salamander", "salamander": {"password": profile["secret"]}}
    if profile.get("mode", "bbr") == "brutal":
        rates = {k: profile[k] for k in ("up", "down")}
        if not all(type(v) is int and v > 0 for v in rates.values()):
            raise ValueError()
        cfg["bandwidth"] = {k: f"{v} mbps" for k, v in rates.items()}
    elif profile.get("mode", "bbr") != "bbr":
        raise ValueError()
    return cfg


def failure(log):
    log.seek(0)
    text = log.read(65536).lower()
    for markers, message in [
        ((b"x509", b"certificate", b"tls:"), "ошибка TLS"),
        ((b"authentication failed", b"auth failed", b"unauthorized", b"status code: 401"), "отказ авторизации"),
        ((b"no such host", b"lookup "), "ошибка DNS"),
        ((b"address already in use",), "локальный порт занят"),
        ((b"config error", b"failed to load", b"invalid config"), "ошибка конфигурации"),
        ((b"timeout", b"deadline exceeded"), "тайм-аут QUIC"),
        ((b"network is unreachable", b"connection refused"), "соединение недоступно"),
    ]:
        if any(m in text for m in markers):
            return message
    return "клиент не установил соединение за 15 с"


def measure(listen, token, expected, speed):
    # Explicit SOCKS5h and a fresh local password prevent direct fallback.
    def fetch(url, fmt=None, limit=10):
        cmd = CURL + ["--socks5-hostname", listen, "--config", "-", "--max-time", str(limit)]
        if fmt:
            cmd += ["-o", os.devnull, "-w", fmt]
        result = subprocess.run(cmd + [url], input=f'proxy-user = "probe:{token}"\n'.encode(),
                                capture_output=True, timeout=limit + 3)
        output = result.stdout.decode(errors="replace").strip()
        if not result.returncode:
            return output, ""
        # Never forward curl stderr or a service-provided response body.
        if result.returncode == 22 and fmt and re.match(r"^\d{3} ", output):
            return "", "HTTP " + output[:3]
        reason = {7: "нет соединения", 28: "тайм-аут", 35: "ошибка TLS",
                  60: "ошибка сертификата", 97: "ошибка SOCKS5"}.get(result.returncode)
        return "", reason or f"curl {result.returncode}"

    times = []
    errors = set()
    for _ in range(3):
        value, error = fetch("https://example.com/", "%{http_code} %{time_starttransfer}")
        if value.startswith("200 "):
            times.append(float(value.split()[1]) * 1000)
        else:
            errors.add(error or "неожиданный ответ")
    latency = f", TTFB {statistics.median(times):.0f} мс" if times else ""
    status = f"HTTPS {len(times)}/3{latency}"
    if errors:
        status += " (" + ", ".join(sorted(errors)) + ")"
    actual = ""
    for url in ("https://api.ipify.org", "https://checkip.amazonaws.com/"):
        try:
            actual = str(ipaddress.ip_address(fetch(url)[0]))
            break
        except ValueError:
            continue
    status += ", выход " + (actual or "не определён")
    if actual and actual != expected:
        status += " (отличается от IP VPS)"
    ok = len(times) == 3 and actual == expected
    if speed:
        result, error = fetch(f"https://speed.cloudflare.com/__down?bytes={SIZE}",
                              "%{http_code} %{size_download} %{time_total}", 30)
        if result.startswith(f"200 {SIZE} ") and float(result.split()[2]) > 0:
            status += f", {SIZE * 8 / float(result.split()[2]) / 1e6:.1f} Мбит/с"
        else:
            status += ", скорость не измерена (" + (error or "неполный ответ") + ")"
            ok = False
    return ok, status


def probe(client, profile, expected, speed):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    listen, token = f"127.0.0.1:{port}", secrets.token_hex(16)
    cfg = client_config(profile, listen, token)
    with tempfile.TemporaryDirectory() as work, tempfile.TemporaryFile() as log:
        path = Path(work) / "client.json"
        with open(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as out:
            json.dump(cfg, out)
        proc = subprocess.Popen([str(client), "client", "--disable-update-check", "-c", str(path)],
                                cwd=work, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 15
            while proc.poll() is None and time.monotonic() < deadline:
                # The default non-lazy client binds SOCKS only after authentication.
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                        pass
                except OSError:
                    time.sleep(0.1)
                    continue
                path.unlink()
                ok, status = measure(listen, token, expected, speed)
                return ok, "QUIC/TLS и вход OK, " + status
            return False, failure(log)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def run(servers, args):
    groups = select(servers, args.server, args.profile)
    if not shutil.which("curl"):
        raise SystemExit("Для проверок нужен curl.")
    passed = total = empty = 0
    with tempfile.TemporaryDirectory() as directory:
        client = get_client(args.client, directory) if any(p for _, p in groups) else None
        for address, profiles in groups:
            print(f"\n{address} · маршрут к IP: {route(address)}", flush=True)
            if not profiles:
                print("  Нет профилей для проверки")
                empty += 1
            endpoints = {}
            for profile in profiles:
                total += 1
                try:
                    host = profile["server"]
                    port = profile.get("port", 443)
                    sni = profile.get("sni") or host
                    key = (host, port, sni)
                    if key not in endpoints:
                        client_config(profile, "127.0.0.1:0", "")
                        info, matched = dns(host, address)
                        endpoints[key] = matched
                        print(f"  {host}:{port} · DNS {info} · TLS по TCP {certificate(address, port, sni)}",
                              flush=True)
                    ok, message = probe(client, profile, address, args.speed)
                    ok = ok and endpoints[key]
                except (KeyError, ValueError, TypeError, OverflowError):
                    ok, message = False, "неверные настройки профиля или ответ проверки"
                except (OSError, subprocess.TimeoutExpired):
                    ok, message = False, "ошибка запуска или сетевой тайм-аут"
                passed += int(ok)
                label = str(profile.get("name", total))
                print(f"  {label!r} · {'OK' if ok else 'ПРОВЕРИТЬ'} · {message}", flush=True)
    print(f"\nVPS: {len(groups)}, без профилей: {empty}. Полностью прошли: {passed}/{total}.")
    return 0 if passed == total and not empty else 1
