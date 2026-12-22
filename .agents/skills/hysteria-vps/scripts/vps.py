#!/usr/bin/env python3
"""Local inventory for Hysteria2 Configurator. Run from a trusted checkout."""
import argparse
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import warnings

ROOT = Path(__file__).resolve().parents[4]
FILE = ROOT / "vps.json"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def read():
    if not FILE.exists() and not FILE.is_symlink():
        return None, {"servers": []}
    info = FILE.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and info.st_nlink == 1 and not info.st_mode & 0o077,
            "Нужен обычный личный vps.json с правами 600.")
    raw = FILE.read_bytes()
    db = json.loads(raw)
    require(isinstance(db["servers"], list), "Некорректный список серверов.")
    return raw, db


def save(original, db):
    ignored = subprocess.run(["git", "check-ignore", "-q", "--", "vps.json"], cwd=ROOT)
    require(ignored.returncode == 0, "Проверьте .gitignore и отсутствие vps.json в индексе Git.")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=ROOT,
                                     prefix="vps.json.", delete=False) as tmp:
        name = Path(tmp.name)
        try:
            json.dump(db, tmp, indent=2, ensure_ascii=False)
            tmp.write("\n")
            tmp.close()
            require(read()[0] == original, "Список изменился. Сначала перечитайте его.")
            os.replace(name, FILE)
        finally:
            name.unlink(missing_ok=True)


def find(db, address):
    matches = [s for s in db["servers"] if s["host"] == address]
    require(len(matches) == 1, "Нужна одна запись с точным SSH-адресом.")
    return matches[0]


def check_target(host, user, port):
    ipaddress.ip_address(host)
    require(re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]*", user)
            and type(port) is int and 1 <= port <= 65535, "Проверьте логин и порт SSH.")


def add(db, args):
    check_target(args.ip, args.user, args.port)
    require(not any(s["host"] == args.ip for s in db["servers"]), "VPS уже есть в списке.")
    entry = dict(host=args.ip, port=args.port, username=args.user, name=args.ip, profiles=[])
    if not args.key:
        require(sys.stdin.isatty(), "Для ввода пароля нужен TTY.")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("SSH password: ")
        require(password, "Для входа по ключу укажите --key.")
        entry["password"] = password
    db["servers"].append(entry)


# OpenSSH calls this temporary program only for password authentication.
# The file contains no password. Never copy a password to argv or the environment.
ASKPASS = """#!/usr/bin/env python3
import json, os, sys
ip = os.environ["VPS_ADDRESS"]
if len(sys.argv) != 2 or ip not in sys.argv[1] or "password" not in sys.argv[1].lower():
    sys.exit(1)
with open(os.environ["VPS_FILE"], encoding="utf-8") as f:
    server, = [s for s in json.load(f)["servers"] if s["host"] == ip]
print(server["password"])
"""


def remote(entry, script, timeout=40):
    host, user, port = entry["host"], entry["username"], entry.get("port", 22)
    check_target(host, user, port)
    cmd = ["ssh", "-T", "-oStrictHostKeyChecking=yes", "-oForwardAgent=no",
           "-oClearAllForwardings=yes", "-oConnectTimeout=12", "-oControlPath=none",
           "-oNumberOfPasswordPrompts=1", "-p", str(port)]
    env = os.environ.copy()
    with tempfile.TemporaryDirectory() as d:
        if entry.get("password"):
            ask = Path(d) / "askpass"
            ask.write_text(ASKPASS, encoding="utf-8")
            ask.chmod(0o700)
            env.update(SSH_ASKPASS=str(ask), SSH_ASKPASS_REQUIRE="force",
                       VPS_ADDRESS=host, VPS_FILE=str(FILE))
            cmd += ["-oPreferredAuthentications=password"]
        else:
            cmd += ["-oBatchMode=yes", "-oPreferredAuthentications=publickey"]
        result = subprocess.run(cmd + [user + "@" + host, "bash -se"], input=script.encode(),
                                capture_output=True, env=env, timeout=timeout)
    if result.returncode:
        for reason in (b"REMOTE HOST IDENTIFICATION HAS CHANGED", b"Host key verification failed",
                       b"Permission denied", b"Connection refused", b"Connection timed out",
                       b"No module named 'yaml'"):
            if reason in result.stderr:
                raise SystemExit(reason.decode())
        raise SystemExit(f"Удалённая команда завершилась с кодом {result.returncode}.")
    return result.stdout


INSPECT = """
uname -sm
if command -v hysteria >/dev/null; then hysteria version | grep '^Version:' || true; fi
systemctl show hysteria-server -p LoadState -p ActiveState -p UnitFileState -p NRestarts || true
ss -nlut | grep -E ':(80|443) ' || true
if test -r /etc/hysteria/config.yaml; then echo 'config readable'; fi
"""

# The only data returned over SSH are the fields used for the selected VPS.
IMPORT = """
python3 - <<'REMOTE'
import json, yaml
with open('/etc/hysteria/config.yaml') as f:
    c = yaml.safe_load(f)
domain, = c['acme']['domains']
port = int(c.get('listen', ':443').rsplit(':', 1)[1])
a = c['auth']
obfs = c.get('obfs') or {}
if obfs and obfs.get('type') != 'salamander':
    raise SystemExit(2)
secret = obfs['salamander']['password'] if obfs else None
if a['type'] == 'userpass':
    accounts = a['userpass']
elif a['type'] == 'password':
    accounts = {None: a['password']}
else:
    raise SystemExit(2)
print(json.dumps([domain,port,secret,list(accounts.items())]))
REMOTE
"""


def merge(entry, payload):
    domain, port, secret, accounts = json.loads(payload)
    require(re.fullmatch(r"[A-Za-z0-9.-]+", domain) and 1 <= port <= 65535 and accounts,
            "Проверьте домен, порт и тип аутентификации.")
    require(secret is None or isinstance(secret, str) and len(secret.encode()) >= 4,
            "Некорректный пароль Salamander.")
    profiles = entry.setdefault("profiles", [])
    for username, password in accounts:
        require(username is None or isinstance(username, str) and username and ":" not in username,
                "Неподдерживаемый логин Hysteria2.")
        require(isinstance(password, str) and password.strip() and not set(password) & set("\r\n"),
                "Проверьте формат пароля Hysteria2.")
        auth = username + ":" + password if username else password
        name = username or "IPv4"
        matching = [p for p in profiles if p["name"] == name]
        require(len(matching) <= 1, "Несколько профилей с одним названием.")
        if matching:
            profile = matching[0]
            require(profile["server"] == domain and profile.get("port", 443) == port
                    and profile.get("sni", domain) in ("", domain)
                    and (not username or profile["auth"].startswith(username + ":")),
                    "Конфликт имён или адресов. Уточните, какой профиль обновить.")
        else:
            profile = dict(name=name, server=domain, port=port, mode="bbr")
            profiles.append(profile)
        profile["auth"] = auth
        if secret:
            profile["secret"] = secret
        else:
            profile.pop("secret", None)
    if entry.get("name") in (None, "", entry["host"]):
        entry["name"] = domain
    return len(accounts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("list")
    test = commands.add_parser("test", help="Проверить подключение через Hysteria2 без SSH")
    target = test.add_mutually_exclusive_group(required=True)
    target.add_argument("server", nargs="?", help="IP, имя VPS или домен")
    target.add_argument("--all", action="store_true", help="Проверить все VPS")
    test.add_argument("--profile", help="Точное имя профиля выбранного VPS")
    test.add_argument("--speed", action="store_true", help="Скачать 10 МБ через каждый профиль")
    test.add_argument("--client", type=Path, help="Путь к установленному официальному клиенту")
    for action in ("add", "inspect", "sync"):
        sub = commands.add_parser(action)
        sub.add_argument("ip")
        if action == "add":
            sub.add_argument("--user", default="root")
            sub.add_argument("--port", type=int, default=22)
            sub.add_argument("--key", action="store_true")
    args = parser.parse_args()
    original, db = read()
    if args.action == "test":
        if args.all and args.profile is not None:
            parser.error("--profile требует один конкретный VPS")
        sys.dont_write_bytecode = True
        import probe
        sys.exit(probe.run(db["servers"], args))
    elif args.action == "list":
        for s in db["servers"]:
            print(s["host"], s.get("name", ""), len(s.get("profiles", [])))
    elif args.action == "add":
        add(db, args)
        save(original, db)
        print("VPS добавлен локально. SSH ещё не проверен.")
    else:
        entry = find(db, args.ip)
        if args.action == "inspect":
            print(remote(entry, INSPECT).decode(), end="")
        else:
            count = merge(entry, remote(entry, IMPORT))
            if db != json.loads(original):
                save(original, db)
            print("Получено профилей:", count, "Всего локально:", len(entry["profiles"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.TimeoutExpired,
            getpass.GetPassWarning):
        sys.exit("Проверьте доступ, адрес VPS и формат конфигурации. Секреты скрыты.")
