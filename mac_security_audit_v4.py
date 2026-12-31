#!/usr/bin/env python3
"""macOS Security Audit v4 — private, read-only snapshot and HTML threat triage.

Python 3.9+, macOS. No third-party package required for default mode.
Use --help for options and --self-test for synthetic validation.
No automatic remediation, credential collection, or deliberate online lookups by default.
"""
import argparse
import collections
import contextlib
import datetime as dt
import gzip
import hashlib
import json
import os
import pathlib
import plistlib
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

if os.name != "nt":
    import pwd

VERSION = "4.5.1"
SCHEMA = 1
P = pathlib.Path
UTC = dt.timezone.utc
CATEGORIES = (
    "Persistence", "Spyware permissions", "Processes", "Network",
    "Executable integrity", "Browser extensions", "Remote access",
    "System configuration", "User accounts", "Historical evidence",
    "Developer environments", "Threat intelligence", "Security posture", "Privacy findings",
)
SEVERITIES = ["Informational", "Low", "Medium", "High", "Critical"]
BULK_CODE_ORIGINS = {"nested application code", "deep executable discovery", "target bundle code"}
MACH_MAGICS = {bytes.fromhex(x) for x in ("feedface","cefaedfe","feedfacf","cffaedfe","cafebabe","bebafeca","cafebabf","bfbafeca")}
SECRET = re.compile(r"(?i)(authorization:\s*bearer\s+\S+|(?:password|passwd|token|api[_-]?key|secret)\s*[=:]\s*[^\s,;]+)")
APP_RE = re.compile(r"^(.+?\.app)(?:/|$)", re.I)
CLAUDE_BUNDLE_ID = "com.anthropic.claudefordesktop"
CLAUDE_ARCHIVE_LIMIT = 256 * 1024 * 1024
CLAUDE_PRIVACY_MARKERS = {
    "Sift": (b"s-cdn.anthropic.com", b"cdn.sift.com", b"cdn.siftscience.com", b"window._sift"),
    "Glistening Summit": (b"glistening_summit", b"glistening summit", b"glisteningsummit"),
    "Umber Finch": (b"umber-finch", b"umber_finch", b"umber finch", b"umberfinch"),
}
UMBER_FINCH_STATE_FILES = ("umber-finch.json", "umber-finch-2.json", "umber-finch-3.json")
CLAUDE_LOG_TYPES = {
    "Desktop": r"main[0-9]*",
    "Web view": r"claude\.ai-web|unknown-window",
    "Filesystem connector": r"mcp-server-Filesystem",
    "Control Chrome connector": r"mcp-server-Control Chrome",
}
CLAUDE_LOG_NAME = re.compile(
    r"(?P<base>" + "|".join(CLAUDE_LOG_TYPES.values()) + r")\.log(?:\.[0-9]+)?(?:\.gz)?$"
)
CLAUDE_LOG_HEADER = re.compile(
    rb"^\[?20[0-9]{2}-[0-9]{2}-[0-9]{2}[T ][0-9:.,+Zz-]+\]?\s+"
    rb"(?:(?:\[(?:info|warn|error|debug|verbose|trace)\]|(?:info|warn|error|debug|verbose|trace)\b)\s*)?", re.I
)
CLAUDE_LOG_COMPONENT = re.compile(rb"^\[(umber[-_]finch|glistening[-_]summit|sift|telemetry)\]\s+", re.I)
CLAUDE_LOG_COMPONENT_NAMES = {
    b"umber-finch":"Umber Finch", b"glistening-summit":"Glistening Summit",
    b"sift":"Sift", b"telemetry":"Telemetry",
}
PRIVACY_LOG_STATUS = {
    "Execution": "A log entry records a component or helper starting.",
    "Launch initiated": "A log entry records a launch beginning. It does not establish that initialization completed.",
    "Transmission logged": "A component logged a successful submission. The payload, recipient and consent were not verified.",
    "Transmission failed or incomplete": "A component logged a failed or incomplete submission. Earlier requests may still have reached a server.",
    "Script load blocked": "The web view logged a content security policy block for a Sift script load.",
    "Privacy setting change logged": "A log entry records a privacy setting or permission change. It does not establish who authorized it.",
    "Local file text returned": "The connector returned text to the local client. These replies do not establish an outbound upload.",
}
PRIVACY_LOG_FILE_LIMIT = 32 * 1024 * 1024
PRIVACY_LOG_TOTAL_LIMIT = 128 * 1024 * 1024
PRIVACY_LOG_LINE_LIMIT = 256 * 1024
PRIVACY_LOG_CHOICES = ("claude-code", "chatgpt", "codex", "whatsapp")
LOG_ROTATION = r"\.log(?:\.[0-9]+)?(?:\.gz)?"
LOG_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
APP_PRIVACY_LOG_SOURCES = {
    "Claude Code": (
        (".claude/debug", LOG_UUID + r"\.txt(?:\.gz)?", False),
        (".claude", r"daemon" + LOG_ROTATION, False),
    ),
    "ChatGPT Classic": tuple(
        (path, r"(?:chatgpt|com\.openai\.chat)(?:[-_.][a-z0-9_-]+)?" + LOG_ROTATION, False)
        for path in ("Library/Logs/com.openai.chat", "Library/Logs/ChatGPT",
                     "Library/Application Support/com.openai.chat/Logs")
    ),
    "ChatGPT/Codex desktop (shared)": (
        ("Library/Logs/com.openai.codex", r"codex-desktop-[a-z0-9_-]+" + LOG_ROTATION, True),
    ),
    "Codex CLI": (
        (".codex/log", r"(?:codex|codex-tui|codex-app-server)" + LOG_ROTATION, False),
        (".codex/log/tui", LOG_UUID + r"(?:\.[0-9]+)?" + LOG_ROTATION, False),
    ),
    "WhatsApp": tuple(
        (path, r"whatsapp(?:[-_.][a-z0-9_-]+)?" + LOG_ROTATION, False)
        for path in (
            "Library/Logs/WhatsApp",
            "Library/Application Support/WhatsApp/Logs",
            "Library/Containers/net.whatsapp.WhatsApp/Data/Library/Logs",
            "Library/Containers/net.whatsapp.WhatsApp/Data/Library/Application Support/WhatsApp/Logs",
            "Library/Group Containers/group.net.whatsapp.WhatsApp.shared/Logs",
        )
    ),
}
APP_PRIVACY_LOG_EXECUTION = {
    "Claude Code": rb"(?:claude code (?:version|started|initialized)|claude(?: code)? daemon (?:started|ready)|starting claude code)\b",
    "ChatGPT Classic": rb"(?:chatgpt|app(?:lication)?) (?:ready|started|launched|initialized)\b",
    "ChatGPT/Codex desktop (shared)": rb"(?:codex (?:client |app[- ]server |desktop |agent |runtime |connection )?initialized|"
                                        rb"app[- ]server (?:process |successfully )?(?:started|ready)|application (?:ready|started)|chatgpt started)\b",
    "Codex CLI": rb"(?:codex(?: cli)? (?:started|initialized)|(?:tui|app[- ]server) (?:started|ready)|tui startup)\b",
    "WhatsApp": rb"(?:whatsapp(?: desktop)?|app(?:lication)?) (?:ready|started|launched|initialized)\b",
}

def now():
    return dt.datetime.now(UTC).isoformat(timespec="seconds")

def clean(value, limit=1200):
    s = SECRET.sub("[redacted]", str(value))
    return s.replace("\x00", "�")[:limit]

def norm(path):
    try:
        return str(P(path).expanduser().resolve(strict=False))
    except (OSError, RuntimeError, ValueError):
        return str(path)

def app_root(path):
    m = APP_RE.match(str(path))
    return m.group(1) if m else None

def entity(path):
    p = norm(path)
    return "path:" + (app_root(p) or p)

def priority(score):
    return SEVERITIES[4 if score >= 85 else 3 if score >= 60 else 2 if score >= 30 else 1 if score else 0]

def threat_tags(signals):
    tags = []
    if signals.keys() & {"local hash IOC match", "local network IOC match", "YARA match", "reputation detections",
                         "Defender detection currently active", "Defender recorded a detection"}:
        tags.append("Malware indicator")
    if "sensitive permission granted" in signals:
        tags.append("Spyware-related signal")
    return tags or (["Review recommended"] if signals else [])


def digest(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:20]

def read_plist(path):
    with open(path, "rb") as f:
        return plistlib.load(f)

def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)

def private_write(path, data):
    path = P(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=".audit-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def text_blob(obj):
    if isinstance(obj, (str, int, float, bool)):
        return clean(obj)
    return clean(json.dumps(obj, ensure_ascii=False, default=str), 1200)

def hash_file(path, max_bytes):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError("not a regular file")
        count = 0
        while True:
            block = f.read(1024 * 1024)
            if not block:
                break
            count += len(block)
            if count > max_bytes:
                raise ValueError("hash size limit")
            h.update(block)
    return h.hexdigest()

def scan_claude_archive(path, max_bytes):
    markers = {marker for values in CLAUDE_PRIVACY_MARKERS.values() for marker in values}
    overlap = max(map(len, markers)) - 1
    tail = b""
    matches = set()
    scanned = 0
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as archive:
        if not stat.S_ISREG(os.fstat(archive.fileno()).st_mode):
            raise ValueError("not a regular archive")
        while scanned < max_bytes:
            chunk = archive.read(min(1024 * 1024, max_bytes - scanned))
            if not chunk:
                return matches, scanned, False
            scanned += len(chunk)
            window = tail + chunk.lower()
            matches.update(marker for marker in markers - matches if marker in window)
            tail = window[-overlap:]
        return matches, scanned, bool(archive.read(1))


def claude_log_event(kind, line, pending):
    header = CLAUDE_LOG_HEADER.match(line)
    if not header:
        return None
    message = line[header.end():].strip()
    if kind == "Web view":
        lowered = message.lower()
        attempt, separator, policy = lowered.partition(b"content security policy")
        # The policy can list Sift as an allowed source for a different,
        # blocked script. Require a Sift host in the actual load message.
        if (separator and b"script-src" in policy and
                re.search(rb"\b(?:load(?:ing)?|execute)\s+(?:(?:the|a)\s+)?script\s+(?:at\s+)?['\"]?https://"
                          rb"(?:s-cdn\.anthropic\.com|cdn\.sift\.com|cdn\.siftscience\.com)(?=[:/\s'\"]|$)", attempt) and
                re.search(rb"\b(?:refused|block(?:ed|ing)|violat(?:es|ion))\b", lowered)):
            return "Sift", "Script load blocked"
        return None

    if kind.endswith(" connector"):
        entry = re.sub(rb"^(?:\[[a-z0-9 -]{1,40}\]\s*){0,2}", b"", message, flags=re.I)
        if entry.lower().startswith(b"server started and connected successfully"):
            pending.clear()
            return kind, "Execution"
        if kind != "Filesystem connector":
            return None
        envelope = re.match(rb"Message from (client|server):\s*(?=\{)", entry, re.I)
        if not envelope:
            return None
        try:
            payload, _ = json.JSONDecoder().raw_decode(entry[envelope.end():].decode("utf-8"))
        except (ValueError, UnicodeError, RecursionError):
            return None
        origin = envelope[1].lower()
        if origin == b"client" and payload.get("method") == "initialize":
            pending.clear()
        identity = payload.get("id")
        if type(identity) not in (str, int) or (isinstance(identity, str) and len(identity) > 128):
            return None
        if origin == b"client":
            pending.discard(identity)
            params = payload.get("params")
            if (payload.get("method") == "tools/call" and isinstance(params, dict) and
                    params.get("name") in ("read_file", "read_text_file", "read_multiple_files") and
                    len(pending) < 256):
                pending.add(identity)
        elif identity in pending and ("result" in payload or "error" in payload):
            pending.discard(identity)
            result = payload.get("result")
            if isinstance(result, dict) and not result.get("isError") and "error" not in payload:
                content = result.get("content")
                if isinstance(content, list) and any(
                    isinstance(part, dict) and part.get("type") == "text" and bool(part.get("text"))
                    for part in content
                ):
                    return kind, "Local file text returned"
        return None

    component = CLAUDE_LOG_COMPONENT.match(message)
    if component:
        name = CLAUDE_LOG_COMPONENT_NAMES[component[1].lower().replace(b"_", b"-")]
        body = message[component.end():].lower()
        if re.match(rb"(?:worker (?:forked|started)|device check started|script executed)\b", body):
            return name, "Execution"
        if re.match(rb"(?:not sent|(?:report|payload|data) (?:failed|rejected|not sent)|failed to (?:send|submit|upload))\b", body):
            return name, "Transmission failed or incomplete"
        if (re.match(rb"(?:successfully (?:sent|submitted|uploaded) (?:a |the )?(?:report|payload|data)|"
                     rb"(?:report|payload|data) (?:sent successfully|submitted successfully|uploaded successfully|accepted by (?:the )?server))"
                     rb"(?:$|[. ,:(])", body)
                and not re.search(rb"\b(?:failed|denied|not sent|rejected|false|preview|dry run)\b", body)):
            return name, "Transmission logged"
        return None

    if privacy_setting_event(message):
        return "Claude Desktop", "Privacy setting change logged"
    return None


def privacy_setting_event(message, extra=b""):
    setting = re.sub(rb"^\[(?:privacy|privacy[- ]settings|permissions|data controls)\]\s*", b"", message, flags=re.I)
    fields = (rb"privacy (?:settings?|preferences?)|model improvement|training consent|data sharing|data retention (?:settings?|policy)|"
              rb"(?:accessibility|screen recording|microphone|camera|full disk access|input monitoring) permission")
    return (
        re.match(rb"(?:"+fields+extra+rb")\s+(?:changed|updated|enabled|disabled|granted|revoked)(?:$|[. ,:(])",
                 setting, re.I)
        and not re.search(rb"\b(?:failed|not changed|could not|denied|preview|dry run)\b", setting, re.I)
    )


def app_privacy_log_event(kind, line, _pending):
    header = CLAUDE_LOG_HEADER.match(line)
    if not header:
        return None
    message = line[header.end():].strip().lower()
    # Rust targets and desktop subsystem tags can precede the event text.
    message = re.sub(rb"^(?:codex_[a-z0-9_]+(?:::[a-z0-9_]+)*:\s*|"
                     rb"\[(?!(?:privacy(?:[- ]settings)?|permissions|data controls|telemetry|analytics|diagnostics|device[- ]check)\])"
                     rb"[a-z0-9][a-z0-9_ .:/-]{0,47}\]\s*){0,3}", b"", message)
    if re.match(APP_PRIVACY_LOG_EXECUTION[kind], message):
        return kind, "Execution"
    if re.match(rb"launching app\b", message) and kind == "ChatGPT/Codex desktop (shared)":
        return kind, "Launch initiated"
    extra = (rb"|read receipts|last seen(?: visibility)?|online status visibility|profile photo visibility"
             if kind == "WhatsApp" else rb"|computer history|data controls")
    if privacy_setting_event(message, extra):
        return kind, "Privacy setting change logged"

    message = re.sub(rb"^\[(?:telemetry|analytics|diagnostics|device[- ]check)\]\s*", b"", message)
    item = rb"(?:diagnostics?(?: report| payload)?|telemetry(?: report| payload| events)?|device (?:report|check report)|privacy report)"
    if re.match(rb"(?:failed to (?:send|submit|upload) (?:the )?"+item+rb"|"+item+rb" (?:not sent|rejected|upload failed))\b",
                message):
        return kind, "Transmission failed or incomplete"
    if (re.match(rb"(?:successfully (?:sent|submitted|uploaded) (?:the )?"+item+rb"|"+item+
                 rb" (?:sent successfully|submitted successfully|uploaded successfully|accepted by (?:the )?server))(?:$|[. ,:(])",
                 message)
            and not re.search(rb"\b(?:failed|denied|not sent|rejected|false|preview|dry run)\b", message)):
        return kind, "Transmission logged"
    return None


def parse_lsof(raw):
    rows, proc, f = [], {}, {}
    def flush():
        if f.get("name"):
            rows.append(dict(proc, **f))
    for line in raw.splitlines():
        if not line:
            continue
        code, value = line[:1], line[1:]
        if code == "p":
            flush()
            proc, f = {"pid": value}, {}
        elif code == "c":
            proc["command"] = value
        elif code == "f":
            flush()
            f = {"fd": value}
        elif code == "n":
            f["name"] = value
        elif code == "t":
            f["type"] = value
        elif code == "P":
            f["protocol"] = value
        elif code == "T" and value.startswith("ST="):
            f["state"] = value[3:]
    flush()
    return rows

def endpoint_host(endpoint):
    target = endpoint.rsplit("->", 1)[-1].strip()
    if target.startswith("[") and "]" in target:
        return target[1:target.index("]")]
    return target.rsplit(":", 1)[0] if ":" in target else target

def system_path(path):
    return str(path).startswith(("/System/Library/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"))

def suspicious_location(path):
    p = str(path)
    return p.startswith(("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/")) or "/Downloads/" in p or "/.Trash/" in p or "/Library/Caches/" in p

class Audit:
    platform_name = "macOS"

    def __init__(self, args):
        self.args = args
        self.findings = {}
        self.coverage = []
        self.inventory = {}
        self.files = {}
        self.candidates = {}
        self.targets = tuple(str(path) for path in args.target)
        self.deferred_files = 0
        self.pid_paths = {}
        self.seen_paths = {}
        self.claude_apps = {}
        self.scanned_files = 0
        self.start = now()
        self.ioc = {"sha256": set(), "ips": set(), "domains": set()}
        self.vt_cache = {}
        self.vt_count = 0
        self.rule = None
        self.home = P(args.home).expanduser().resolve() if args.home else self.user_home()
        self.uid = (self.home.stat().st_uid if self.home.exists() else os.getuid()) if os.name != "nt" else None
        self.macos = ""
        self.current = ""
        self._errors = collections.Counter()

    @staticmethod
    def user_home():
        if os.name == "nt":
            return P.home()
        target = os.environ.get("SUDO_USER") if os.geteuid() == 0 else None
        try:
            return P(pwd.getpwnam(target).pw_dir) if target else P.home()
        except KeyError:
            return P.home()

    def add(self, category, title, subject, *, identity=None, signals=None, evidence=None, confidence="Limited", action="", stable=None, path=None, tags=()):
        location = path if path is not None else subject if str(subject).startswith("/") else None
        item = None
        if location is not None:
            item = self.record_path(location)
        subject = clean(subject, 600)
        identity = identity or "other:" + subject
        sigs = signals or {}
        evidence = {clean(k, 120): text_blob(v) for k,v in (evidence or {}).items()}
        key = digest(category + "|" + title + "|" + identity + "|" + str(stable or ""))
        score = min(100, sum(sigs.values()))
        self.findings[key] = {
            "id": key, "category": category, "title": title, "subject": subject,
            "entity": identity, "signals": sigs, "evidence": evidence, "score": score,
            "severity": priority(score), "tags": [*threat_tags(sigs), *tags], "confidence": confidence, "action": action,
        }
        if item is not None:
            item["findings"].add(key)
        return key

    def record_path(self, path, kind=None, check=None, limitation=None):
        path = os.path.abspath(P(path).expanduser())
        item = self.inventory.setdefault(path, {
            "subject": clean(path, 4096), "kind": "File", "collectors": set(),
            "checks": set(), "limitations": set(), "findings": set(),
        })
        if kind:
            item["kind"] = kind
        item["collectors"].add(self.current or "Setup")
        if check:
            item["checks"].add(check)
        if limitation:
            item["limitations"].add(limitation)
        return item

    @contextlib.contextmanager
    def assessing(self, path, check):
        try:
            yield
        except Exception:
            self.record_path(path, limitation=check + " incomplete")
            raise
        else:
            self.record_path(path, check=check)

    def safe_exec(self, path):
        """Screen file type without executing the candidate."""
        try:
            if not stat.S_ISREG(P(path).stat().st_mode):
                self.record_path(path, "Other", limitation="Non-regular file")
                return False
            with open(path, "rb") as f:
                magic = f.read(4)
        except OSError:
            self.record_path(path, limitation="File-type screening incomplete")
            return False
        self.record_path(path, check="File type screened")
        return (magic in MACH_MAGICS or magic.startswith(b"#!") or
                P(path).suffix.lower() in {".sh",".command",".py",".scpt",".applescript",".js",".dylib",".so"})

    def error(self, detail):
        self._errors[self.current or "Setup"] += 1
        if self._errors[self.current or "Setup"] <= 30:
            self.coverage.append({"check": self.current or "Setup", "status": "Partial", "detail": clean(detail,350)})

    def run(self, argv, *, timeout=None, ok=(0,), optional=False, cap=8_000_000):
        binary = argv[0]
        if not os.path.isabs(binary) or not P(binary).is_file():
            if not optional:
                self.error("Command unavailable: " + binary)
            return None
        try:
            # Redirect to temporary private files and read bounded output, no shell.
            with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
                proc = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                    timeout=timeout or self.args.timeout, env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C","HOME":str(self.home)}, check=False)
                out.seek(0); err.seek(0)
                body = out.read(cap+1); msg = err.read(8192).decode("utf-8","replace")
            if proc.returncode not in ok:
                if not optional:
                    self.error(f"{P(binary).name}: exit {proc.returncode}: {clean(msg,220)}")
                return None
            if len(body) > cap:
                self.error(f"{P(binary).name}: output truncated")
            return body[:cap].decode("utf-8","replace"), msg, proc.returncode
        except (OSError, subprocess.TimeoutExpired) as exc:
            if not optional:
                self.error(f"{P(binary).name}: {type(exc).__name__}")
            return None

    def check(self, name, fn):
        self.current = name
        prev = self._errors[name]
        print("Checking " + name, file=sys.stderr, flush=True)
        start = time.monotonic()
        try:
            fn()
        except Exception as exc:
            self.error(f"{type(exc).__name__}: {exc}")
        n = self._errors[name] - prev
        self.coverage.append({"check": name, "status": "Partial" if n else "Completed",
                              "detail": f"{n} limitations/errors; {time.monotonic()-start:.1f}s" if n else f"{time.monotonic()-start:.1f}s (no collector error reported)"})

    def walk(self, root, depth=4, excluded=()):
        root = P(root)
        if not root.exists():
            return

        def fail(exc):
            path = exc.filename or root
            self.record_path(path, "Folder", limitation="Directory inaccessible")
            self.error(f"Directory inaccessible: {path}")

        count = 0
        for directory, dirs, files in os.walk(root, followlinks=False, onerror=fail):
            self.record_path(directory, "Folder", check="Directory listed")
            level = len(P(directory).relative_to(root).parts)
            for name in sorted(dirs):
                p = P(directory, name)
                self.record_path(p, "Folder", check="Directory entry listed")
                if name in excluded or p.is_symlink() or (depth is not None and level >= depth):
                    dirs.remove(name)
                    reason = ("Excluded private data" if name in excluded else
                              "Symbolic link skipped" if p.is_symlink() else "Walk depth limit")
                    self.record_path(p, limitation=reason)
            dirs.sort()
            for name in sorted(files):
                count += 1
                if count > self.args.max_entries:
                    self.record_path(root, "Folder", limitation="Directory entry limit reached")
                    self.error(f"Directory entry limit reached: {root}")
                    return
                p = P(directory, name)
                self.record_path(p, check="Directory entry listed")
                if name in excluded or p.is_symlink():
                    self.record_path(p, limitation="Excluded private data" if name in excluded else "Symbolic link skipped")
                else:
                    yield p

    def queue_file(self, path, *, origin, ident=None, within=None):
        resolved = norm(path)
        if within is not None and not P(resolved).is_relative_to(within):
            self.record_path(path, limitation="Target resolves outside the app bundle")
            self.error(f"Target resolves outside the app bundle: {path}")
            return
        self.record_path(resolved, check=f"Candidate from {origin}")
        sources = self.candidates.setdefault(resolved, {})
        sources.setdefault(origin, ident)

    def candidate_priority(self, path, sources):
        try:
            mode = P(path).stat().st_mode
        except OSError:
            mode = 0
        risky = bool(mode & stat.S_IWOTH) or suspicious_location(path)
        if "target app executable" in sources:
            tier = 0
        elif sources.keys() - BULK_CODE_ORIGINS:
            tier = 1
        elif risky or P(path).parent.name == "MacOS":
            tier = 2
        elif "deep executable discovery" in sources:
            tier = 3
        else:
            tier = 4
        return tier, not risky, path.casefold(), path

    def inspect_candidates(self):
        for path, sources in sorted(self.candidates.items(), key=lambda item: self.candidate_priority(*item)):
            origin = next((source for source in sources if source not in BULK_CODE_ORIGINS), next(iter(sources)))
            if self.targets and not any(P(norm(path)).is_relative_to(root) for root in self.targets):
                self.record_path(path, limitation="Target resolves outside the app bundle")
                self.error(f"Target resolves outside the app bundle: {path}")
                continue
            self.inspect(path, origin=origin, ident=sources[origin])
        if self.deferred_files:
            self.error(f"Executable inspection cap reached: {self.deferred_files} candidates deferred. Increase --max-files or use --target.")

    def inspect(self, path, *, origin="", ident=None):
        path = norm(path)
        self.record_path(path, check=f"Candidate from {origin}" if origin else "Executable candidate")
        if path in self.files:
            return self.files[path]
        p = P(path)
        try:
            st = p.stat()
            if not stat.S_ISREG(st.st_mode):
                self.record_path(path, "Other", limitation="Non-regular file")
                return {}
        except OSError as e:
            self.record_path(path, limitation="File unavailable")
            self.error(f"Cannot inspect {path}: {type(e).__name__}")
            return {}
        if len(self.files) >= self.args.max_files:
            self.record_path(path, limitation="Executable inspection cap reached")
            self.deferred_files += 1
            return {}
        self.files[path] = {}
        ident = ident or entity(path)
        data = {"path":path,"size":st.st_size,"owner_uid":st.st_uid,"mode":oct(stat.S_IMODE(st.st_mode)),
                "mtime":dt.datetime.fromtimestamp(st.st_mtime,UTC).isoformat(),
                "birthtime":dt.datetime.fromtimestamp(getattr(st,"st_birthtime",st.st_ctime),UTC).isoformat()}
        signals = {}
        confidence = "Limited"
        try:
            with self.assessing(path, "SHA-256 hashing"):
                data["sha256"] = hash_file(p, self.args.max_hash_mb * 1024 * 1024)
        except (OSError, ValueError) as e:
            self.error(f"Hash not collected for {path}: {e}")
        # CPython on macOS does not expose os.getxattr.
        quarantine = self.run(["/usr/bin/xattr", "-p", "com.apple.quarantine", path],
                              ok=(0, 1), optional=True, cap=4096)
        if quarantine is None:
            self.record_path(path, limitation="Quarantine attribute not assessed")
            self.error(f"Quarantine attribute not assessed: {path}")
        elif quarantine[2] == 0:
            q = quarantine[0].rstrip("\r\n")
            # Only quarantine flags, date and agent. Avoid UUIDs and URLs.
            data["quarantine"] = ";".join(q.split(";")[:3])
            self.record_path(path, check="Quarantine attribute checked")
        elif "no such xattr:" not in quarantine[1].lower():
            self.record_path(path, limitation="Quarantine attribute not assessed")
            self.error(f"Quarantine attribute not assessed: {path}")
        else:
            self.record_path(path, check="Quarantine attribute checked")
        if self.safe_exec(p):
            try:
                with open(p,"rb") as fh:
                    macho = fh.read(4) in MACH_MAGICS
            except OSError:
                macho = False
            if macho:
                r = self.run(["/usr/bin/codesign","-dv","--verbose=4",path],ok=(0,1),optional=True)
                verify = self.run(["/usr/bin/codesign","--verify","--strict","--verbose=2",path],ok=(0,1),optional=True)
                if verify and verify[2] != 0:
                    data["signature diagnostic"] = clean(verify[1] or verify[0], 800)
                if r and r[2] == 0:
                    for line in r[1].splitlines():
                        if line.startswith(("Identifier=","TeamIdentifier=","Authority=","CDHash=")):
                            k,v=line.split("=",1)
                            if k in data:
                                data[k] += "; " + v
                            else:
                                data[k]=v
                if verify is None or r is None:
                    data["signature"] = "Not assessed"
                    self.record_path(path, limitation="Code signature not assessed")
                    self.error(f"Code signature not assessed: {path}")
                elif verify[2] == 0:
                    data["signature"] = "Valid (integrity only)"
                elif r[2] != 0 and "not signed" in r[1].lower():
                    data["signature"] = "Unsigned"
                    signals["unsigned executable"] = 15
                else:
                    data["signature"] = "Verification failed"
                    signals["signature verification failure"] = 30
                    confidence = "Moderate"
                # Gatekeeper checks optional; not a notarization guarantee.
                if self.args.gatekeeper and app_root(path):
                    g=self.run(["/usr/sbin/spctl","--assess","--type","execute","--verbose=2",app_root(path)],ok=(0,1,3),optional=True)
                    data["Gatekeeper assessment"] = clean(g[1] or g[0],220) if g else "Unavailable"
            else:
                data["signature"] = "Script or non-Mach-O; not equivalent to an unsigned binary"
        if suspicious_location(path):
            signals["unexpected executable location"] = 15
        if st.st_mode & stat.S_IWOTH:
            signals["world-writable executable"] = 20
        if origin:
            data["observed via"] = origin
        self.files[path] = data
        self.scanned_files += 1
        self.record_path(path, check="Executable inspection")
        self.add("Executable integrity","Executable inspected",path,identity=ident,stable=path,signals=signals,
                 evidence=data,confidence=confidence,action="Verify publisher, installation origin and file integrity if unexpected.")
        sha = data.get("sha256","")
        if sha and sha in self.ioc["sha256"]:
            self.add("Threat intelligence","Local SHA-256 indicator match",path,identity=ident,stable=sha,
                signals={"local hash IOC match":85},evidence={"sha256":sha,"source":self.args.ioc or ""},confidence="High",
                action="Validate IOC provenance and preserve evidence before remediation.")
        if self.rule and st.st_size <= self.args.max_hash_mb*1024*1024:
            try:
                with self.assessing(path, "YARA scan"):
                    matches=self.rule.match(path,timeout=10)
                for m in matches:
                    self.add("Threat intelligence","YARA rule match",path,identity=ident,stable=path+str(m),
                        signals={"YARA match":60},evidence={"rule":str(m),"sha256":sha},confidence="Moderate",
                        action="Review rule quality and file provenance; a rule match is not proof.")
            except Exception as e:
                self.error(f"YARA {path}: {type(e).__name__}")
        elif self.rule:
            self.record_path(path, limitation="YARA size limit")
        if self.args.virustotal and sha and signals:
            self.vt(path, sha, ident)
        return data

    def vt(self,path,sha,ident):
        if sha in self.vt_cache or self.vt_count >= self.args.vt_limit:
            return
        key=os.getenv("VT_API_KEY")
        if not key:
            if self.vt_count == 0:
                self.error("VirusTotal requested but VT_API_KEY missing")
            self.vt_count = self.args.vt_limit
            return
        self.vt_count+=1
        try:
            req=urllib.request.Request("https://www.virustotal.com/api/v3/files/"+sha,headers={"x-apikey":key})
            with urllib.request.urlopen(req,timeout=12) as response:
                result=json.loads(response.read(2_000_000))
            stats=result["data"]["attributes"]["last_analysis_stats"]
            mal=int(stats.get("malicious",0))
            self.vt_cache[sha]=mal
            self.add("Threat intelligence","VirusTotal hash reputation",path,identity=ident,stable=sha,
                     signals={"reputation detections":60 if mal>=5 else 25 if mal else 0},
                     evidence={"SHA-256":sha,"malicious":mal,"suspicious":stats.get("suspicious"),"total":sum(stats.values())},
                     confidence="Moderate" if mal else "Limited",action="Review detection vendors and scan date. A zero count does not establish safety.")
        except urllib.error.HTTPError as e:
            self.error(f"VirusTotal hash lookup HTTP {e.code}; no file uploaded")
            if e.code == 429:
                self.vt_count=self.args.vt_limit
        except Exception as e:
            self.error(f"VirusTotal hash lookup: {type(e).__name__}")

    def load_intel(self):
        if self.args.ioc:
            with self.assessing(self.args.ioc, "IOC input read"):
                raw=read_json(self.args.ioc)
            for k in self.ioc:
                vals=raw.get(k,[])
                if not isinstance(vals,list):
                    raise ValueError("IOC field must be a list: "+k)
                self.ioc[k]={str(v).strip().lower().rstrip(".") for v in vals if isinstance(v,str) and v.strip()}
            self.ioc["sha256"]={v for v in self.ioc["sha256"] if re.fullmatch(r"[0-9a-f]{64}",v)}
            self.add("Threat intelligence","Local IOC set loaded",self.args.ioc,evidence={**{k:len(v) for k,v in self.ioc.items()},"source":raw.get("source","User-supplied"),"updated":raw.get("updated","Not provided")})
        if self.args.yara:
            try:
                import yara
                with self.assessing(self.args.yara, "YARA rules loaded"):
                    self.rule=yara.compile(filepath=self.args.yara)
            except Exception as e:
                self.error(f"YARA rules not loaded: {type(e).__name__}: {e}")
        if self.ioc["domains"]:
            self.coverage.append({"check":"Domain IOC matching","status":"Partial","detail":"Socket snapshot uses numeric addresses; domain IOC matching requires an observed hostname. DNS history/SNI attribution is not collected."})
        if not self.args.ioc and not self.args.yara and not self.args.virustotal:
            self.coverage.append({"check":"Threat intelligence","status":"Not configured","detail":"No local IOCs, YARA rules or online hash reputation enabled."})

    def processes(self):
        r=self.run(["/bin/ps","-axo","pid=,ppid=,uid=,comm="])
        if not r:
            return
        for line in r[0].splitlines():
            parts=line.strip().split(None,3)
            if len(parts)<4:
                continue
            pid,ppid,uid,comm=parts
            if comm.startswith("/") and P(comm).is_file():
                self.pid_paths[pid]=norm(comm)
                self.record_path(comm, check="Process path observed")
                ident=entity(comm)
                sig={"process in unusual location":20} if suspicious_location(comm) else {}
                if not system_path(norm(comm)):
                    self.queue_file(comm,origin="running process")
            else:
                ident="pid:"+pid
                sig={}
            self.add("Processes","Running process",comm,identity=ident,stable=pid,signals=sig,
                     evidence={"pid":pid,"ppid":ppid,"uid":uid,"executable":self.pid_paths.get(pid,"Unresolved (ps comm)"),},
                     action="Review unknown processes and their parent process.")
        # ps comm may contain a shortened name. lsof txt records provide further context.
        r=self.run(["/usr/sbin/lsof","-nP","-d","txt","-Fpcfnt"],timeout=max(60,self.args.timeout),ok=(0,1),cap=12_000_000)
        if r:
            for row in parse_lsof(r[0]):
                p=row.get("name","")
                pid=row.get("pid","")
                if not p.startswith("/") or not P(p).is_file():
                    continue
                if pid not in self.pid_paths and p.endswith("(deleted)"):
                    continue
                # First executable-looking text file is heuristic, not a guaranteed main image.
                if pid not in self.pid_paths and self.safe_exec(p) and not p.endswith((".dylib",".so")):
                    self.pid_paths[pid]=norm(p)
                    if not system_path(norm(p)):
                        self.queue_file(p,origin="lsof text mapping (candidate)")
                if not system_path(norm(p)) and self.safe_exec(p) and (suspicious_location(p) or p.endswith((".dylib",".so"))):
                    self.queue_file(p,origin="loaded text mapping")
                    self.add("Processes","Non-system loaded code mapping",p,identity=entity(p),stable=pid+":"+p,
                             signals={"unusual mapped executable":20} if suspicious_location(p) else {},evidence={"pid":pid,"process":row.get("command","")})
        if os.geteuid()!=0:
            self.error("Process and lsof visibility may exclude other users and protected processes.")

    def persistence(self):
        roots=[P("/Library/LaunchAgents"),P("/Library/LaunchDaemons"),self.home/"Library/LaunchAgents"]
        for root in roots:
            for p in self.walk(root,1):
                if p.suffix!=".plist":
                    continue
                try:
                    with self.assessing(p, "Launch item metadata checked"):
                        obj=read_plist(p)
                        if not isinstance(obj,dict):
                            raise ValueError("not a dictionary")
                except Exception as e:
                    self.error(f"Plist {p}: {type(e).__name__}")
                    continue
                args=obj.get("ProgramArguments",[])
                args=args if isinstance(args,list) else []
                target=obj.get("Program") or (args[0] if args else "")
                target=str(target)
                if not target and isinstance(obj.get("BundleProgram"),str):
                    target=obj["BundleProgram"]
                resolved=norm(target) if target.startswith("/") else ""
                ident=entity(resolved) if resolved else "launch:"+str(obj.get("Label",p))
                signals={}
                if resolved and suspicious_location(resolved):
                    signals["persistence in unusual location"]=30
                if resolved and not P(resolved).exists():
                    signals["missing persisted executable"]=10
                interpreter=P(target).name.lower() in {"sh","bash","zsh","python","python3","osascript","perl","ruby","node","env"}
                scripts=[]
                if interpreter:
                    signals["persisted interpreter"]=15
                    if any(a in ("-c","-e","-eval","--eval") for a in args if isinstance(a,str)):
                        signals["inline persisted interpreter code"]=15
                    # Report absolute existing script paths only, never raw argument strings.
                    for a in args[1:]:
                        if isinstance(a,str) and a.startswith("/") and P(a).is_file():
                            scripts.append(norm(a))
                            self.queue_file(a,origin="persisted interpreter script",ident=entity(a))
                            self.add("Persistence","Interpreter script target",a,identity=entity(a),stable=str(p),
                                     signals={"persisted interpreter":15},evidence={"launch plist":str(p),"interpreter":target})
                if resolved and P(resolved).is_file() and not system_path(resolved):
                    self.queue_file(resolved,origin="launch item")
                self.add("Persistence","Launch item",str(p),identity=ident,stable=str(p),signals=signals,
                         evidence={"label":obj.get("Label",""),"program":target,"script paths":scripts,
                                   "RunAtLoad":obj.get("RunAtLoad",False),"KeepAlive":obj.get("KeepAlive",False),
                                   "argument count":len(args),"argument values":"Omitted for privacy"},
                         action="Confirm this service belongs to software you recognize.")
        for domain in ("system",f"gui/{self.uid}"):
            r=self.run(["/bin/launchctl","print",domain],cap=2_000_000)
            if r:
                labels=re.findall(r"(?m)^\s*\d+\s+[-\d]+\s+([\w.:-]+)\s*$",r[0])
                self.add("Persistence","launchd service domain",domain,evidence={"parsed label count":len(labels),"sample labels":labels[:50],"note":"Best-effort launchctl text parsing; may not enumerate all active services."})
        for p in [self.home/x for x in (".zshrc",".zprofile",".zlogin",".bashrc",".bash_profile",".profile")] + [P("/etc/zshrc"),P("/etc/profile")]:
            if p.is_file():
                self.queue_file(p,origin="shell startup")
                self.add("Persistence","Shell startup file",str(p),identity=entity(p),evidence={"content":"Not included"})
        for spool in (P("/usr/lib/cron/tabs"),P("/var/at/jobs"),P("/etc/periodic")):
            for p in self.walk(spool,2):
                self.record_path(p, limitation="Scheduled-task contents not inspected")
                self.add("Persistence","Scheduled-task artifact",str(p),identity=entity(p),evidence={"content":"Not included"})
        r=self.run(["/usr/bin/crontab","-l"],ok=(0,1))
        if r and r[2]==0:
            active=[l for l in r[0].splitlines() if l.strip() and not l.lstrip().startswith("#")]
            self.add("Persistence","Current-user crontab",str(self.uid),evidence={"entry count":len(active),"contents":"Omitted for privacy"})
        elif r and "no crontab" not in r[1].lower():
            self.error("crontab could not be verified")

    def background_items(self):
        r=self.run(["/usr/bin/sfltool","dumpbtm"],timeout=max(self.args.timeout,45))
        if r:
            blocks=re.split(r"(?m)^\s*#?\d+:\s*$",r[0])
            n=0
            for b in blocks:
                fields={}
                for line in b.splitlines():
                    m=re.match(r"\s*(Name|Identifier|Team Identifier|URL|Executable Path|Disposition|Type|Developer Name):\s*(.+)",line)
                    if m:
                        fields[m[1]]=m[2]
                if not fields:
                    continue
                target=fields.get("Executable Path","")
                if not target and fields.get("URL","").startswith("file://"):
                    target=urllib.parse.unquote(urllib.parse.urlparse(fields["URL"]).path)
                ident=entity(target) if target.startswith("/") else "btm:"+fields.get("Identifier",str(n))
                n+=1
                fields.pop("URL",None)
                if target.startswith("/") and P(target).is_file():
                    self.queue_file(target,origin="background item")
                self.add("Persistence","Registered background item",fields.get("Name",fields.get("Identifier",target)),identity=ident,
                         stable=fields.get("Identifier",str(n)),evidence=fields)
            if not n:
                self.error("No background-item records parsed; verify sfltool format or access.")

    def permissions(self):
        services={"kTCCServiceAccessibility","kTCCServiceListenEvent","kTCCServiceScreenCapture","kTCCServiceSystemPolicyAllFiles",
                  "kTCCServiceCamera","kTCCServiceMicrophone","kTCCServiceAppleEvents","kTCCServicePostEvent","kTCCServiceRemoteDesktop",
                  "kTCCServiceSystemPolicyAppBundles","kTCCServiceSystemPolicySysAdminFiles"}
        for db in (self.home/"Library/Application Support/com.apple.TCC/TCC.db",P("/Library/Application Support/com.apple.TCC/TCC.db")):
            try:
                self.record_path(db)
                uri=db.as_uri()+"?mode=ro"
                with sqlite3.connect(uri,uri=True,timeout=2) as con:
                    cols={r[1] for r in con.execute("PRAGMA table_info(access)")}
                    if not {"service","client","client_type"}<=cols:
                        raise ValueError("Unsupported TCC schema")
                    auth="auth_value" if "auth_value" in cols else "allowed" if "allowed" in cols else None
                    if auth is None:
                        raise ValueError("Unknown TCC authorization column")
                    fields=["service","client","client_type",auth]+[c for c in ("last_modified","indirect_object_identifier") if c in cols]
                    for row in con.execute("SELECT "+",".join(fields)+" FROM access"):
                        rec=dict(zip(fields,row))
                        if rec["service"] not in services:
                            continue
                        granted=rec[auth]==(2 if auth=="auth_value" else 1)
                        client=str(rec["client"])
                        path=client if rec["client_type"]==1 and client.startswith("/") else self.seen_paths.get(client,"")
                        ident=entity(path) if path else "bundle:"+client
                        signals={"sensitive permission granted":15} if granted else {}
                        rec["interpretation"]="Allowed (schema heuristic)" if granted else "Other/denied/unknown"
                        rec["database"]=str(db)
                        if path and P(path).is_file():
                            self.queue_file(path,origin="TCC permission")
                        self.add("Spyware permissions","Sensitive TCC permission",client,identity=ident,stable=str(db)+rec["service"]+str(rec.get("indirect_object_identifier","")),signals=signals,evidence=rec,
                            action="Review the grant in System Settings > Privacy & Security; legitimate apps may need this.")
                self.record_path(db, check="Sensitive permission records queried")
            except (sqlite3.Error,OSError,ValueError) as e:
                self.record_path(db, limitation="Sensitive permission records unavailable")
                self.error(f"TCC not readable {db}: {type(e).__name__}: {e}. Full Disk Access may be required; sudo alone is insufficient.")

    def application_metadata(self, bundle, *, targeted=False):
        try:
            plist = bundle/"Contents/Info.plist"
            if targeted and not P(norm(plist)).is_relative_to(bundle):
                raise ValueError("Info.plist resolves outside the app bundle")
            with self.assessing(plist, "Bundle metadata checked"):
                info = read_plist(plist)
                bid = info.get("CFBundleIdentifier")
                exe = info.get("CFBundleExecutable")
            self.record_path(bundle, check="Bundle metadata checked")
            if bid:
                self.seen_paths[bid] = str(bundle)
            if bid == CLAUDE_BUNDLE_ID:
                self.claude_apps[P(norm(bundle))] = info.get("CFBundleShortVersionString", "")
            if isinstance(exe, str) and exe not in ("", ".", "..") and P(exe).name == exe:
                self.queue_file(bundle/"Contents/MacOS"/exe,
                                origin="target app executable" if targeted else "installed app",
                                within=bundle if targeted else None)
            elif targeted:
                self.record_path(bundle, limitation="Main executable not identified from Info.plist")
                self.error(f"Main executable not identified from Info.plist: {bundle}")
            self.add("Executable integrity", "Installed application", str(bundle), identity=entity(bundle),
                     evidence={"bundle ID":bid,"version":info.get("CFBundleShortVersionString","")})
            if re.search(r"(?i)(teamviewer|anydesk|rustdesk|splashtop|screenconnect|connectwise|logmein|realvnc|remotepc|nomachine|parsec|jump desktop)", str(bid)+" "+bundle.name):
                self.add("Remote access", "Remote-access application inventory", str(bundle), identity=entity(bundle),
                         evidence={"bundle ID":bid,"version":info.get("CFBundleShortVersionString","")},
                         action="Legitimate remote-support tools are commonly used; confirm this installation and its access settings are expected.")
            return True
        except (OSError, ValueError, TypeError, AttributeError, plistlib.InvalidFileException) as exc:
            self.record_path(bundle, limitation="Bundle metadata assessment incomplete")
            self.error(f"Application metadata {bundle}: {type(exc).__name__}: {exc}")
            return False

    def targeted_applications(self):
        for path in self.targets:
            bundle = P(path)
            contents = bundle/"Contents"
            self.record_path(bundle, "Folder", check="Explicit app target")
            if not P(norm(contents)).is_relative_to(bundle):
                self.record_path(bundle, limitation="Contents resolves outside the app bundle")
                self.error(f"Contents resolves outside the app bundle: {bundle}")
                continue
            self.application_metadata(bundle, targeted=True)
            result = self.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", "--verbose=2", path],
                              ok=(0, 1), optional=True)
            signals = {}
            evidence = {}
            if result is None:
                self.record_path(bundle, limitation="Bundle signature verification unavailable")
                self.error(f"Bundle signature verification unavailable: {bundle}")
                evidence["status"] = "Not assessed"
            else:
                self.record_path(bundle, check="Full bundle signature checked")
                evidence["status"] = "Verification failed" if result[2] else "Valid (integrity only)"
                if result[2]:
                    signals["signature verification failure"] = 30
                    # Verbose codesign lists nested items before printing its diagnostic.
                    evidence["diagnostic"] = (result[1] or result[0])[-1200:].strip()
            self.add("Executable integrity", "Full bundle signature verification", path,
                     identity=entity(bundle), signals=signals, evidence=evidence,
                     confidence="Moderate" if signals else "Limited",
                     action="Use the diagnostic to investigate signature failures and verify the app's publisher.")
            for file in self.walk(contents, depth=None):
                if P(norm(file)).is_relative_to(bundle) and self.safe_exec(file):
                    self.queue_file(file, origin="target bundle code", within=bundle)

    def applications(self):
        roots=[P("/Applications"),self.home/"Applications",P("/Library/PrivilegedHelperTools"),P("/usr/local/bin"),P("/opt/homebrew/bin")]
        for root in roots:
            if not root.exists():
                continue
            if root.name=="Applications":
                def fail(exc):
                    self.record_path(exc.filename or root, "Folder", limitation="Directory inaccessible")
                    self.error(str(exc))
                for directory,dirs,files in os.walk(root,followlinks=False,onerror=fail):
                    self.record_path(directory, "Folder", check="Directory listed")
                    for d in dirs:
                        path = P(directory, d)
                        self.record_path(path, "Folder", check="Directory entry listed",
                                         limitation="Symbolic link skipped" if path.is_symlink() else None)
                    for name in files:
                        self.record_path(P(directory, name), check="Directory entry listed")
                    dirs[:]=sorted(d for d in dirs if not P(directory,d).is_symlink())
                    for d in dirs[:]:
                        if not d.lower().endswith(".app"):
                            continue
                        dirs.remove(d)
                        bundle=P(directory,d)
                        if self.application_metadata(bundle) and self.args.deep:
                            for p in self.walk(bundle/"Contents",5):
                                if self.safe_exec(p):
                                    self.queue_file(p, origin="nested application code")
            else:
                for p in self.walk(root,1):
                    if self.safe_exec(p):
                        self.queue_file(p,origin="helper or local executable")
        if self.args.deep:
            for root in (self.home/"Downloads",self.home/"Library/Application Support",self.home/"Library/Caches",P("/Library/Application Support"),P("/private/tmp")):
                private_names = {"Cookies","Local Storage","Session Storage","IndexedDB","Web Storage","Keychains","Mail","Messages"}
                for p in self.walk(root,4,excluded=private_names):
                    # Restrict initial reads to executable-looking paths; never open browser/password databases.
                    if (p.suffix.lower() in {".sh",".command",".py",".scpt",".applescript",".js",".dylib",".so"} or os.access(p,os.X_OK)) and self.safe_exec(p):
                        self.queue_file(p,origin="deep executable discovery")

    def claude_privacy(self):
        for bundle, version in sorted(self.claude_apps.items()):
            missing = []
            for name in ("app.asar", "ion-dist.asar"):
                path = bundle/"Contents/Resources"/name
                try:
                    if not P(norm(path)).is_relative_to(bundle):
                        raise ValueError("archive resolves outside the bundle")
                    matches, scanned, truncated = scan_claude_archive(path, CLAUDE_ARCHIVE_LIMIT)
                except FileNotFoundError:
                    missing.append(name)
                    continue
                except (OSError, ValueError) as exc:
                    self.record_path(path, limitation="Claude archive unreadable or unsafe to open")
                    self.error(f"Could not read Claude archive {path}: {exc}")
                    continue
                self.record_path(path, check="Scanned for Claude privacy markers",
                                 limitation="Claude archive byte limit reached" if truncated else None)
                if truncated:
                    self.error(f"Claude archive byte limit reached: {path}")
                for label, markers in CLAUDE_PRIVACY_MARKERS.items():
                    found = [marker.decode("ascii") for marker in markers if marker in matches]
                    if found:
                        self.add(
                            "Privacy findings", f"Claude Desktop: {label} references", str(path),
                            identity=entity(bundle), stable=str(path), tags=("Privacy finding",),
                            evidence={
                                "Claude version": version, "markers": found, "bytes inspected": scanned,
                                "archive coverage": "Partial" if truncated else "Complete",
                                "interpretation": "Static reference in bundled code. Whether it ran or sent data was not assessed.",
                            },
                        )
            if missing:
                self.record_path(bundle, limitation="Expected Claude archives missing: " + ", ".join(missing))
                self.error(f"Expected Claude archives missing from {bundle}: {', '.join(missing)}")

    def umber_finch_state(self):
        root = self.home/"Library/Application Support/Claude"
        if not P(norm(root)).is_relative_to(self.home):
            self.record_path(root, "Folder", limitation="Claude data directory resolves outside the selected home")
            self.error(f"Claude data directory resolves outside the selected home: {root}")
            return
        for name in UMBER_FINCH_STATE_FILES:
            path = root/name
            try:
                mode = path.lstat().st_mode
            except FileNotFoundError:
                continue
            except OSError as exc:
                self.record_path(path, limitation="Umber Finch state file metadata unavailable")
                self.error(f"Could not check Umber Finch state file {path}: {exc}")
                continue
            if not stat.S_ISREG(mode):
                self.record_path(path, "Other", limitation="Expected a regular Umber Finch state file")
                self.error(f"Skipped non-regular Umber Finch state path: {path}")
                continue
            self.record_path(path, check="Known Umber Finch state filename matched")
            self.add(
                "Privacy findings", "Claude Desktop: Umber Finch local state file", str(path),
                identity="path:"+str(root), stable=name, tags=("Privacy finding",),
                evidence={
                    "filename": name, "scope": "Filename and file type only. File contents were not read.",
                    "interpretation": "A local trace of the feature. The filename alone cannot establish what ran or what data was sent.",
                },
            )

    def claude_log_check(self):
        root = self.home/"Library/Logs/Claude"
        if not P(norm(root)).is_relative_to(self.home):
            self.error("Claude log directory resolves outside the selected home.")
            return
        try:
            with os.scandir(root) as entries:
                files = sorted(entry.name for entry in entries if CLAUDE_LOG_NAME.fullmatch(entry.name))
        except FileNotFoundError:
            self.error("Claude Desktop log directory was not found.")
            return
        except OSError:
            self.error("Claude Desktop log directory could not be listed.")
            return
        if not files:
            self.error("No recognized Claude Desktop log files were found.")
            return

        candidates = []
        for filename in files:
            base = CLAUDE_LOG_NAME.fullmatch(filename)["base"]
            kind = next(group for group, pattern in CLAUDE_LOG_TYPES.items() if re.fullmatch(pattern, base))
            candidates.append((root/filename, kind))
        self.scan_privacy_logs("Claude Desktop", candidates, claude_log_event)

    def app_privacy_log_check(self, label):
        candidates = {}
        for relative, pattern, date_shards in APP_PRIVACY_LOG_SOURCES[label]:
            root = self.home/relative
            if norm(root) != str(root):
                self.error(f"A linked {label} diagnostic log location was skipped.")
                continue
            try:
                info = root.stat()
            except FileNotFoundError:
                continue
            except OSError:
                self.error(f"A {label} diagnostic log location was inaccessible.")
                continue
            if not stat.S_ISDIR(info.st_mode):
                self.error(f"A {label} diagnostic log location was not a directory.")
                continue

            def directory_error(_exc):
                self.error(f"A {label} diagnostic log directory could not be listed.")

            for directory, dirs, files in os.walk(root, followlinks=False, onerror=directory_error):
                path = P(directory)
                depth = len(path.relative_to(root).parts)
                if date_shards and depth < 3:
                    digits = 4 if depth == 0 else 2
                    dirs[:] = [name for name in dirs if re.fullmatch(r"[0-9]{"+str(digits)+r"}", name)]
                else:
                    dirs.clear()
                for filename in files:
                    if not re.fullmatch(pattern, filename, re.I):
                        continue
                    file = path/filename
                    try:
                        info = file.lstat()
                    except OSError:
                        self.error(f"A {label} diagnostic log was unavailable.")
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        self.error(f"A non-regular {label} diagnostic log was skipped.")
                        continue
                    candidates[file] = info.st_mtime_ns
        if not candidates:
            self.error(f"No readable diagnostic logs with recognized filenames were found for {label}.")
            return
        newest = sorted(candidates, key=lambda path: (-candidates[path], path))
        self.scan_privacy_logs(label, [(path, label) for path in newest], app_privacy_log_event)

    def scan_privacy_logs(self, label, candidates, classify):
        counts = collections.Counter()
        files_read = 0
        total = 0
        seen_web = set()
        file_cap = self.args.privacy_log_max_files
        if len(candidates) > file_cap:
            self.error(f"{label} log file count limit reached ({file_cap} files); "
                       f"{len(candidates) - file_cap} beyond the configured cap.")
        for path, kind in candidates[:file_cap]:
            limit = min(PRIVACY_LOG_FILE_LIMIT, PRIVACY_LOG_TOTAL_LIMIT - total)
            if not limit:
                self.error(f"{label} total log read limit reached.")
                break
            pending = set()
            skipping_line = long_line = clipped = False
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with contextlib.ExitStack() as stack:
                    raw = stack.enter_context(os.fdopen(fd, "rb"))
                    if not stat.S_ISREG(os.fstat(raw.fileno()).st_mode):
                        raise ValueError("not a regular file")
                    log = stack.enter_context(gzip.GzipFile(fileobj=raw)) if path.name.lower().endswith(".gz") else raw
                    files_read += 1
                    remaining = limit
                    while remaining:
                        size = min(PRIVACY_LOG_LINE_LIMIT, remaining)
                        line = log.readline(size)
                        if not line:
                            break
                        total += len(line)
                        remaining -= len(line)
                        if len(line) == size and not line.endswith(b"\n"):
                            skipping_line = True
                            long_line |= size == PRIVACY_LOG_LINE_LIMIT
                            continue
                        if skipping_line:
                            skipping_line = False
                            pending.clear()
                            continue
                        event = classify(kind, line, pending)
                        if event and kind == "Web view":
                            key = hashlib.sha256(line.rstrip()).digest()
                            if key in seen_web:
                                continue
                            if len(seen_web) < 16384:
                                seen_web.add(key)
                        if event:
                            counts[event] += 1
                    if remaining == 0:
                        clipped = skipping_line or bool(log.read(1))
            except (OSError, EOFError, ValueError, zlib.error):
                self.error(f"A diagnostic log in the {kind} group could not be fully read.")
            if long_line:
                self.error(f"Oversized records were skipped in the {kind} log group.")
            if clipped:
                self.error(f"A Claude Desktop log in the {kind} group reached a byte limit.")

        for (component, event), count in sorted(counts.items()):
            self.add(
                "Privacy findings", f"{label} logs: {component} – {event}" if label != component else f"{label} logs: {event}",
                component, identity=f"other:{label} log review", tags=("Privacy finding",),
                evidence={"event": event, "matching log records": count, "interpretation": PRIVACY_LOG_STATUS[event]},
            )
        self.coverage.append({
            "check": f"{label} log scope",
            "status": "Partial" if self._errors[self.current] else "Completed",
            "detail": f"Read {files_read} of {len(candidates)} recognized log files or rotations. "
                      f"{sum(counts.values())} matched log records. Retention and log formats limit coverage.",
        })

    def network(self):
        r=self.run(["/usr/sbin/lsof","-nP","-i","-FpcfntPT"],ok=(0,1),timeout=max(45,self.args.timeout))
        if r:
            for row in parse_lsof(r[0]):
                pid=row.get("pid","")
                name=row.get("name","")
                host=endpoint_host(name).lower().rstrip(".")
                ident=entity(self.pid_paths[pid]) if pid in self.pid_paths else "pid:"+pid
                signals={}
                if "->" in name and (host in self.ioc["ips"] or host in self.ioc["domains"]):
                    signals["local network IOC match"]=75
                if row.get("state")=="LISTEN" and name.startswith(("*:","0.0.0.0:","[::]:")):
                    signals["wildcard listener"]=10
                if pid in self.pid_paths and suspicious_location(self.pid_paths[pid]) and "->" in name:
                    signals["unusual executable with connection"]=25
                self.add("Network","Active socket",name,identity=ident,stable=pid+name+row.get("protocol",""),signals=signals,
                         evidence=row,confidence="Moderate" if signals else "Limited",
                         action="Check application ownership and whether connection is expected; network activity alone is not malware.")
        for command in (["/usr/sbin/scutil","--dns"],["/usr/sbin/scutil","--proxy"]):
            r=self.run(command)
            if r:
                # Report limited configuration fields, not proxy credentials or full raw output.
                lines=[clean(l.strip(),200) for l in r[0].splitlines() if re.search(r"(?i)(nameserver\[|ProxyEnable|Proxy\s*:|Port\s*:|ProxyAutoConfigEnable|ProxyAutoDiscoveryEnable)",l)]
                self.add("System configuration","Network configuration",command[-1],evidence={"settings":lines[:80]})
        if os.geteuid()!=0:
            self.error("Socket view may be incomplete without elevated permissions.")

    def browsers(self):
        chrome=[self.home/"Library/Application Support"/x for x in ("Google/Chrome","Chromium","BraveSoftware/Brave-Browser","Microsoft Edge","Vivaldi","Arc/User Data")]
        for root in chrome:
            if not root.exists():
                continue
            try:
                with self.assessing(root, "Browser profile directories checked"):
                    self.record_path(root, "Folder")
                    profiles=[p for p in root.iterdir() if p.is_dir() and (p/"Extensions").is_dir()]
            except OSError as e:
                self.error(str(e)); continue
            for profile in profiles:
                self.record_path(profile, "Folder", check="Extension directory located")
                for p in self.walk(profile/"Extensions",3):
                    if p.name!="manifest.json":
                        continue
                    try:
                        with self.assessing(p, "Extension manifest checked"):
                            obj=read_json(p)
                            extid=p.parent.parent.name
                            perm=obj.get("permissions",[])+obj.get("host_permissions",[])
                            risky=set(perm)&{"debugger","nativeMessaging","management","cookies","webRequest","webRequestBlocking","clipboardRead","<all_urls>"}
                        self.add("Browser extensions","Chromium extension",obj.get("name",extid),identity="extension:"+extid,
                                 stable=str(p),path=p,signals={"broad browser permissions":15} if risky else {},
                                 evidence={"browser":root.name,"profile":profile.name,"id":extid,"version":obj.get("version",""),
                                           "permissions":perm,"path":str(p)},
                                 action="Review extensions you do not recognize and permissions they request.")
                    except (OSError,ValueError,TypeError) as e:
                        self.error(f"Manifest {p}: {type(e).__name__}")
        for p in self.walk(self.home/"Library/Application Support/Firefox/Profiles",2):
            if p.name!="extensions.json":
                continue
            try:
                with self.assessing(p, "Extension inventory read"):
                    addons=read_json(p).get("addons",[])
                for ext in addons:
                    if ext.get("type")=="extension":
                        self.add("Browser extensions","Firefox extension",ext.get("defaultLocale",{}).get("name",ext.get("id","")),
                            identity="extension:"+str(ext.get("id","")),stable=str(p)+str(ext.get("id","")),
                            evidence={"id":ext.get("id"),"active":ext.get("active"),"version":ext.get("version"),"path":str(p)})
            except (OSError,ValueError,TypeError) as e:
                self.error(f"Firefox {p}: {type(e).__name__}")
        r=self.run(["/usr/bin/pluginkit","-m","-p","com.apple.Safari.web-extension"],ok=(0,1))
        if r:
            self.add("Browser extensions","Safari web extension registrations","Safari",evidence={"registrations":r[0].splitlines()[:75],"note":"Registration does not establish enabled state"})
        for root in (self.home/"Library/Application Support/Google/Chrome/NativeMessagingHosts",P("/Library/Google/Chrome/NativeMessagingHosts"),self.home/"Library/Application Support/Mozilla/NativeMessagingHosts"):
            for p in self.walk(root,1):
                if p.suffix==".json":
                    try:
                        with self.assessing(p, "Native messaging manifest checked"):
                            obj=read_json(p)
                            target=obj.get("path","")
                        if isinstance(target,str) and target.startswith("/") and P(target).is_file():
                            self.queue_file(target,origin="browser native messaging")
                        self.add("Browser extensions","Native messaging host",str(p),identity=entity(target) if str(target).startswith("/") else "native:"+str(p),evidence={"name":obj.get("name"),"path":target})
                    except (ValueError,OSError) as e:
                        self.error(str(e))

    def configuration(self):
        for title,cmd in (
            ("System Integrity Protection",["/usr/bin/csrutil","status"]),
            ("Authenticated root",["/usr/bin/csrutil","authenticated-root","status"]),
            ("Gatekeeper",["/usr/sbin/spctl","--status"]),
            ("FileVault",["/usr/bin/fdesetup","status"]),
            ("Firewall",["/usr/libexec/ApplicationFirewall/socketfilterfw","--getglobalstate"]),
            ("MDM enrollment",["/usr/bin/profiles","status","-type","enrollment"]),
            ("Remote Login",["/usr/sbin/systemsetup","-getremotelogin"]),
            ("Remote Apple Events",["/usr/sbin/systemsetup","-getremoteappleevents"]),
        ):
            r=self.run(cmd)
            if not r:
                continue
            result=clean(r[0] or r[1],700)
            if title.startswith("Remote") and not re.fullmatch(
                r"\s*"+re.escape(title)+r":\s*(?:On|Off)\s*", r[0], re.I
            ):
                self.error(f"{title} status unavailable: {result.strip() or 'no On/Off status returned'}")
                continue
            weak=(title in {"System Integrity Protection","Authenticated root","Gatekeeper","Firewall"} and "disabled" in result.lower()) or (title=="FileVault" and "off" in result.lower())
            self.add("Remote access" if title.startswith("Remote") else "Security posture",title,title,
                     signals={"security control disabled":25} if weak else {},evidence={"status":result},
                     action="Verify security control settings match your intended configuration.")
        r=self.run(["/bin/launchctl","print-disabled","system"])
        if r:
            entries=[line.strip() for line in r[0].splitlines() if re.search(r"(?i)(screenshar|remotedesktop|sshd|remoteappleevents)",line)]
            self.add("Remote access","Sharing-related launchd configuration","system domain",
                     evidence={"entries":entries[:50],"note":"Disabled-service overrides are not proof of an active listener; correlate with network findings."})
        for title,cmd in (("User certificate trust settings",["/usr/bin/security","dump-trust-settings"]),("Admin certificate trust settings",["/usr/bin/security","dump-trust-settings","-d"])):
            r=self.run(cmd,ok=(0,1))
            if r:
                if r[2] == 1 and "no trust settings" not in (r[0]+r[1]).lower():
                    self.error(f"{title} unavailable")
                else:
                    self.add("System configuration",title,title,evidence={"summary":clean(r[0] or r[1],1000)},
                        action="Investigate any unexpected custom certificate trust entries.")
        r=self.run(["/usr/bin/systemextensionsctl","list"])
        if r:
            for line in r[0].splitlines():
                if "[" in line and "]" in line:
                    self.add("System configuration","System extension registration",clean(line,360),evidence={"registration":line})
        r=self.run(["/usr/bin/profiles","list","-type","configuration"])
        if r:
            self.add("System configuration","Configuration profile inventory","profiles",evidence={"listing":clean(r[0],1200),"note":"IDs may be personal; no profile payload collected."},
                     action="Review unrecognized management and configuration profiles.")
        for loc in (P("/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"),P("/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist"),P("/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist")):
            if loc.is_file():
                try:
                    with self.assessing(loc, "XProtect metadata checked"):
                        obj=read_plist(loc)
                    self.add("Security posture","XProtect component",str(loc),evidence={"version":obj.get("CFBundleVersion"),"modified":dt.datetime.fromtimestamp(loc.stat().st_mtime,UTC).isoformat()})
                except Exception as e:
                    self.error(str(e))
        keychain = "/Library/Keychains/System.keychain"
        r=self.run(["/usr/bin/security","find-certificate","-a","-Z",keychain],timeout=45)
        self.record_path(keychain, check="Certificate fingerprints queried" if r else None,
                         limitation=None if r else "Certificate inventory unavailable")
        if r:
            hashes=re.findall(r"(?im)^SHA-256 hash:\s*([A-F0-9]+)",r[0])
            self.add("System configuration","System keychain certificate inventory","System.keychain",path=keychain,
                     evidence={"SHA-256 fingerprints":hashes[:100],"count":len(hashes),"note":"Certificate presence is not evidence of root trust or malware; custom trust settings not exhaustively assessed."})

    def accounts(self):
        r=self.run(["/usr/bin/dscl",".","-read","/Groups/admin","GroupMembership"])
        if r:
            self.add("User accounts","Administrative group membership","admin",evidence={"members":r[0].strip()},action="Verify all admin accounts are expected.")
        r=self.run(["/usr/bin/dscl",".","-list","/Users","UniqueID"])
        if r:
            for line in r[0].splitlines():
                a=line.split()
                if len(a)==2 and a[1].isdigit() and int(a[1])>=500:
                    self.add("User accounts","Local user account",a[0],evidence={"uid":a[1]})
        for p in (self.home/".ssh/authorized_keys",self.home/".ssh/authorized_keys2"):
            if p.is_file():
                try:
                    # Fingerprint file as a whole, never disclose key contents.
                    with self.assessing(p, "SSH keys file fingerprinted"):
                        evidence={"sha256":hash_file(p,1024*1024),"mode":oct(stat.S_IMODE(p.stat().st_mode))}
                    self.add("Remote access","SSH authorized keys file",str(p),identity=entity(p),
                             evidence=evidence,
                             action="Confirm all authorized keys belong to you.")
                except (OSError,ValueError) as e:
                    self.error(str(e))

    def history(self):
        r=self.run(["/usr/bin/log","show","--last",f"{self.args.history_hours}h","--style","compact","--predicate",'subsystem CONTAINS[c] "XProtect" OR subsystem == "com.apple.backgroundtaskmanagement"'],timeout=max(90,self.args.timeout),cap=4_000_000)
        if r:
            # Count relevant events only. Unified logs may contain private values.
            lines=r[0].splitlines()
            matches=[l for l in lines if re.search(r"(?i)(malware|detection|remediat|blocked|quarantine)",l)]
            self.add("Historical evidence","Unified log keywords","XProtect/background tasks",
                     evidence={"window hours":self.args.history_hours,"log lines":len(lines),"keyword matches":len(matches),"note":"Keyword counts, not confirmed detections; inspect Console locally."},
                     signals={"historical security event keywords":10} if matches else {})
        r=self.run(["/usr/sbin/pkgutil","--pkgs"],cap=1_000_000)
        if r:
            self.add("Historical evidence","Installer package receipts","pkgutil",evidence={"receipt count":len(r[0].splitlines()),"sample":r[0].splitlines()[:100]})

    def developer(self):
        for root in (self.home/".vscode/extensions",self.home/".cursor/extensions"):
            if not root.exists(): continue
            for p in self.walk(root,1):
                if p.name!="package.json": continue
                try:
                    with self.assessing(p, "IDE extension metadata checked"):
                        info=read_json(p)
                    self.add("Developer environments","IDE extension",str(info.get("name",p.parent.name)),
                             identity="ide:"+str(info.get("publisher",""))+"."+str(info.get("name",p.parent.name)),stable=str(p),path=p,
                             evidence={"publisher":info.get("publisher"),"version":info.get("version"),"path":str(p)})
                except (OSError,ValueError) as e:
                    self.error(str(e))
        for root in self.args.project:
            root=P(root).expanduser()
            for p in self.walk(root/".git/hooks",1):
                if not p.name.endswith(".sample") and self.safe_exec(p):
                    self.queue_file(p,origin="Git hook")
                    self.add("Developer environments","Git hook",str(p),identity=entity(p),evidence={"project":str(root)})
        if not self.args.project:
            self.coverage.append({"check":"Git hooks","status":"Not configured","detail":"Use --project PATH for repositories to inspect."})

    def correlate(self):
        groups=collections.defaultdict(list)
        for f in self.findings.values():
            groups[f["entity"]].append(f)
        result=[]
        for ident, items in groups.items():
            signals={}
            for f in items:
                for k,v in f["signals"].items():
                    signals[k]=max(signals.get(k,0),v)
            cats=sorted({f["category"] for f in items})
            score=min(100,sum(signals.values()))
            if len([f for f in items if f["signals"]]) and "Persistence" in cats and "Spyware permissions" in cats and "Network" in cats:
                signals["cross-category surveillance context"]=10
                score=min(100,score+10)
            result.append({"entity":ident,"score":score,"severity":priority(score),"signals":signals,"categories":cats,
                           "findings":[f["id"] for f in items],"subject":ident.split(":",1)[-1]})
            for f in items:
                f["entity_score"]=score
                f["entity_severity"]=priority(score)
        return sorted(result,key=lambda g:(-g["score"],g["subject"]))

    def inventory_rows(self):
        rows = []
        linked = set()
        for item in self.inventory.values():
            findings = [self.findings[key] for key in sorted(item["findings"])]
            linked.update(item["findings"])
            tags = sorted({tag for finding in findings for tag in finding["tags"]})
            checks = sorted(item["checks"])
            limitations = sorted(item["limitations"])
            assessed = "Executable inspection" in checks or "Full bundle signature checked" in checks
            # Listing and metadata describe a path's scope. A folder does not
            # inherit the classification of its contents or related entities.
            if not tags:
                tags = ["Assessment incomplete" if limitations else
                        "No indicators found" if assessed else "Not assessed for threats"]
            score = max((f["score"] for f in findings), default=0)
            rows.append({
                "subject": item["subject"], "kind": item["kind"], "checks": checks,
                "collectors": sorted(item["collectors"]), "limitations": limitations,
                "tags": tags, "severity": priority(score) if assessed or score or "Privacy finding" in tags else "Unrated",
                "score": score, "findings": [f["id"] for f in findings],
            })
        for f in self.findings.values():
            if f["id"] not in linked:
                rows.append({
                    "subject": f["subject"], "kind": "Observation", "checks": [f["title"]],
                    "collectors": [f["category"]], "limitations": [],
                    "tags": f["tags"] or ["No indicators found"], "severity": f["severity"],
                    "score": f["score"], "findings": [f["id"]],
                })
        return sorted(rows, key=lambda row: (-row["score"], row["subject"].casefold(), row["kind"]))

    def baseline(self):
        # Compare stable artifact identities, not PIDs or transient sockets. Absence is not proof of deletion.
        categories={"Persistence","Spyware permissions","Executable integrity","Browser extensions","Developer environments","User accounts","Remote access"}
        current={}
        for f in self.findings.values():
            if f["category"] in categories:
                ev={k:v for k,v in f["evidence"].items() if k not in {"observed via", "signature diagnostic"}}
                current[f["id"]]={"category":f["category"],"subject":f["subject"],"fingerprint":digest(json.dumps(ev,sort_keys=True))}
        changes=[]
        if self.args.baseline:
            try:
                with self.assessing(self.args.baseline, "Baseline snapshot read"):
                    prior=read_json(self.args.baseline)
                scope = prior.get("scope", {})
                if (prior.get("schema") != SCHEMA or scope.get("platform", "macOS") != self.platform_name or
                        scope.get("home") != str(self.home) or
                        tuple(sorted(scope.get("targets", []))) != self.targets):
                    raise ValueError("baseline schema, platform, user or target scope differs")
                previous=prior["baseline_index"]
                for key,v in current.items():
                    status="New" if key not in previous else "Changed" if v["fingerprint"]!=previous[key]["fingerprint"] else ""
                    if status:
                        changes.append(dict(v,status=status))
                        if key in self.findings:
                            self.findings[key]["baseline_status"]=status
                for key,v in previous.items():
                    if key not in current:
                        changes.append(dict(v,status="Not observed (may be scan coverage)"))
            except Exception as e:
                self.error(f"Baseline unavailable: {e}")
        return current,changes

    def collect(self):
        r=self.run(["/usr/bin/sw_vers"])
        self.macos=clean(r[0],300) if r else "Unknown"
        self.check("Threat intelligence setup", self.load_intel)
        if self.targets:
            collectors = [("Targeted application inventory", self.targeted_applications)]
            self.coverage.append({
                "check":"Background items (sfltool)", "status":"Not configured",
                "detail":"Skipped in targeted app scans. Use --background-items in a whole-Mac scan.",
            })
            self.coverage.append({"check":"Whole-Mac collectors","status":"Not configured",
                                  "detail":"Targeted scan covers the selected app bundles. Process, network, persistence, browser profile and system privacy checks require a whole-Mac scan. Explicitly selected log checks run separately."})
        else:
            collectors = [("Running processes",self.processes),("Persistence",self.persistence)]
            if self.args.background_items:
                collectors.append(("Background items (sfltool)", self.background_items))
            else:
                self.coverage.append({
                    "check": "Background items (sfltool)", "status": "Not configured",
                    "detail": "Skipped by default. Use --background-items to read registered login and background items. macOS may ask for administrator approval.",
                })
            collectors.extend([
                ("Application and executable inventory",self.applications),("Spyware permissions (TCC)",self.permissions),
                ("Network",self.network),("Browser extensions",self.browsers),("System configuration and security posture",self.configuration),
                ("User accounts and remote access",self.accounts),("Historical evidence",self.history),("Developer environments",self.developer),
            ])
        for name, fn in collectors:
            self.check(name, fn)
        if self.claude_apps:
            self.check("Claude Desktop privacy markers", self.claude_privacy)
        else:
            self.coverage.append({
                "check": "Claude Desktop privacy markers", "status": "Not configured",
                "detail": "No Claude Desktop bundle was identified in the app inventory for this scan.",
            })
        if not self.targets or self.claude_apps:
            self.check("Umber Finch local state files", self.umber_finch_state)
        if self.args.claude_logs and (not self.targets or self.claude_apps):
            self.check("Claude Desktop logs", self.claude_log_check)
        else:
            self.coverage.append({
                "check": "Claude Desktop logs", "status": "Not configured",
                "detail": "Skipped by default. Use --claude-logs in a whole-Mac scan or with a Claude Desktop target."
                          if not self.args.claude_logs else "Skipped because no Claude Desktop bundle was identified among the app targets.",
            })
        selected = set(self.args.privacy_logs)
        log_groups = (
            ("Claude Code", {"claude-code"}),
            ("ChatGPT Classic", {"chatgpt"}),
            ("ChatGPT/Codex desktop (shared)", {"chatgpt", "codex"}),
            ("Codex CLI", {"codex"}),
            ("WhatsApp", {"whatsapp"}),
        )
        for label, flags in log_groups:
            if flags & selected:
                self.check(f"{label} logs", lambda: self.app_privacy_log_check(label))
            else:
                self.coverage.append({
                    "check": f"{label} logs", "status": "Not configured",
                    "detail": "Skipped. Select this app with --privacy-logs to review local diagnostics.",
                })
        self.check("Prioritized executable inspection", self.inspect_candidates)
        if not self.targets:
            self.coverage.extend([
                {"check":"Continuous behavior / credential access","status":"Not configured","detail":"Snapshot only. No historical credential-store access attribution, keylogging, memory analysis, or privileged Endpoint Security event stream. Use independent real-time protection for these threats."},
                {"check":"System executables","status":"Not configured","detail":"Protected system-path executables are not individually hashed during routine process/persistence enumeration. System state is assessed separately."},
            ])
        self.current="Baseline"
        index,changes=self.baseline()
        groups=self.correlate()
        return {"schema":SCHEMA,"version":VERSION,"started":self.start,"finished":now(),
                "scope":{"platform":self.platform_name,"home":str(self.home),"uid":self.uid,"root":os.geteuid()==0,"macOS":self.macos,"deep":self.args.deep,
                         "targets":self.targets,"deferred_files":self.deferred_files,
                         "background_items":self.args.background_items,"claude_logs":self.args.claude_logs,
                         "privacy_logs":sorted(selected),"privacy_log_max_files":self.args.privacy_log_max_files,
                         "max_files":self.args.max_files,"max_entries":self.args.max_entries,"hash_limit_mb":self.args.max_hash_mb,
                         "online_hash_lookup":self.args.virustotal,"YARA":bool(self.rule),"baseline":bool(self.args.baseline)},
                "findings":sorted(self.findings.values(), key=lambda f:(-f["entity_score"],-f["score"],f["category"],f["subject"])),
                "inventory":self.inventory_rows(),"groups":groups,"coverage":self.coverage,"baseline_index":index,"changes":changes,"inspected_files":self.scanned_files}

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'">
<title>Mac Security Audit</title>
<style>
:root{color-scheme:light dark;--bg:#f3f5f7;--panel:#fff;--ink:#192331;--muted:#596877;--line:#dce3e9;--accent:#096b69;--accentSoft:#e6f3f1;--critical:#a51d29;--high:#b34b11;--medium:#816009;--low:#25638c;--info:#596877;--shadow:0 2px 12px #24354c0b}
@media(prefers-color-scheme:dark){:root{--bg:#11191f;--panel:#1a252e;--ink:#eef4f6;--muted:#acbdc9;--line:#34464f;--accent:#6ce0ce;--accentSoft:#223d3a;--critical:#ff8390;--high:#ffb283;--medium:#e7ca76;--low:#88c4ef;--info:#a6b6c9;--shadow:none}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}main{max-width:1440px;margin:auto;padding:30px 36px 60px}header{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin:0 0 24px}h1{font-size:30px;letter-spacing:-1.2px;line-height:1.15;margin:0 0 6px}h2{font-size:19px;margin:0 0 12px;letter-spacing:-.3px}h3{font-size:15px;margin:0 0 8px}p{margin:0 0 10px}.muted{color:var(--muted)}.eyebrow{font-size:12px;text-transform:uppercase;letter-spacing:.09em;color:var(--accent);font-weight:700;margin-bottom:8px}.pill{display:inline-flex;padding:3px 9px;border:1px solid currentColor;border-radius:6px;font-size:12px;font-weight:650;white-space:nowrap}.Critical{color:var(--critical)}.High{color:var(--high)}.Medium{color:var(--medium)}.Low{color:var(--low)}.Informational{color:var(--info)}.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px;box-shadow:var(--shadow)}.metrics{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin:16px 0}.metric{padding:15px}.metric button{display:block;width:100%;text-align:left;background:none;border:0;padding:0;cursor:pointer;color:inherit}.num{display:block;font-size:30px;font-weight:700;font-variant-numeric:tabular-nums;line-height:1.25}.metric .label{color:var(--muted);font-size:12px}.overview{display:grid;grid-template-columns:1.25fr 1fr;gap:14px;margin:14px 0}.barrow{display:grid;grid-template-columns:145px 1fr 36px;gap:10px;align-items:center;margin:7px 0}.barrow button{background:none;border:0;color:var(--ink);font:inherit;text-align:left;padding:0;cursor:pointer}.bar{height:8px;background:var(--line);border-radius:100px;overflow:hidden}.bar i{display:block;height:100%;background:var(--accent);border-radius:100px}.alert{border-left:4px solid var(--medium);padding:11px 14px;margin:14px 0;background:var(--panel);border-radius:0 8px 8px 0}.alert.demo{border-color:var(--accent)}.tabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin:26px 0 16px;overflow:auto}.tabs button{background:none;border:0;border-bottom:3px solid transparent;color:var(--muted);font:inherit;font-weight:650;padding:12px 16px;cursor:pointer;white-space:nowrap}.tabs button[aria-selected=true]{color:var(--accent);border-bottom-color:var(--accent)}.toolbar{display:flex;align-items:end;gap:10px;flex-wrap:wrap;margin-bottom:14px}.control{display:flex;flex-direction:column;gap:4px;min-width:130px}.control.grow{flex:1;min-width:200px}.control label{color:var(--muted);font-size:12px;font-weight:650}input,select,button.action{border:1px solid var(--line);background:var(--panel);color:var(--ink);font:inherit;border-radius:8px;min-height:38px;padding:7px 10px}button.action{cursor:pointer;font-weight:650}button.action:hover,.metric:hover{border-color:var(--accent)}button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid var(--accent);outline-offset:2px}.tableWrap{overflow:auto;border:1px solid var(--line);border-radius:10px;background:var(--panel)}table{width:100%;border-collapse:collapse;text-align:left;table-layout:auto}th{background:var(--accentSoft);color:var(--muted);font-size:12px;white-space:nowrap}th,td{padding:12px;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}.findingTitle{font-weight:650}.path{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;overflow-wrap:anywhere;word-break:break-word;color:var(--muted);margin-top:4px}.score{font-size:18px;font-weight:700;font-variant-numeric:tabular-nums}.detailRow td{background:var(--bg);padding:16px}.detailGrid{display:grid;grid-template-columns:1fr 1fr;gap:16px}.fields{display:grid;grid-template-columns:minmax(90px,150px) 1fr;gap:5px 12px;margin:0;overflow-wrap:anywhere}.fields dt{font-size:12px;color:var(--muted)}.fields dd{margin:0;white-space:pre-wrap;font-size:12px;overflow-wrap:anywhere}.empty{padding:32px;text-align:center;color:var(--muted)}.pagination{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:14px 0}.pagination div{display:flex;gap:8px}.group{border-bottom:1px solid var(--line);padding:12px 0}.group:last-child{border-bottom:0}.groupHead{display:flex;align-items:center;gap:12px;justify-content:space-between}.groupTitle{overflow-wrap:anywhere;min-width:0}.coverageSummary{display:flex;gap:12px;flex-wrap:wrap;margin:6px 0 16px}.status{display:inline-block;padding:2px 7px;border-radius:5px;border:1px solid var(--line);font-weight:650;font-size:12px}.footer{font-size:12px;color:var(--muted);margin-top:28px}details summary{cursor:pointer;font-weight:600}details{margin-top:10px}.scope{white-space:pre-wrap;font-size:12px;overflow-wrap:anywhere}.hidden,[hidden]{display:none!important}@media(max-width:950px){main{padding:20px}.metrics{grid-template-columns:repeat(3,1fr)}.overview{grid-template-columns:1fr}.detailGrid{grid-template-columns:1fr}}@media(max-width:580px){main{padding:12px}header{flex-direction:column}.metrics{grid-template-columns:repeat(2,1fr)}h1{font-size:24px}.panel{padding:12px}.barrow{grid-template-columns:120px 1fr 25px}.toolbar{align-items:stretch}.control{flex:1}.fields{grid-template-columns:1fr}.tableWrap{font-size:12px}th,td{padding:9px}}
</style>
</head>
<body>
<main>
<header><div><div class="eyebrow">Local threat investigation</div><h1>Mac Security Audit</h1><div id="subtitle" class="muted"></div></div><span id="mode" class="pill Informational">Read-only snapshot</span></header>
<div id="notices"></div>
<div id="metrics" class="metrics"></div>
<section class="overview"><div class="panel"><h2>Findings by category</h2><div id="bars"></div></div><div class="panel"><h2>Highest-priority entities</h2><div id="top"></div><p class="muted" style="margin-top:12px;font-size:12px">Entity scores combine distinct indicators across related findings, not the number of duplicate records.</p></div></section>
<nav class="tabs" aria-label="Report sections" role="tablist"><button role="tab" data-tab="inventory" aria-selected="true">Scan inventory</button><button role="tab" data-tab="findings" aria-selected="false">Findings</button><button role="tab" data-tab="entities" aria-selected="false">Correlated entities</button><button role="tab" data-tab="changes" aria-selected="false">Baseline changes</button><button role="tab" data-tab="coverage" aria-selected="false">Coverage & limitations</button></nav>
<section id="inventory" role="tabpanel">
<p class="muted">Browse paths and observations recorded by the enabled checks. Some system checks keep summaries only. Expand an item to see which checks ran, any limitations, and the evidence.</p>
<p class="muted">“No indicators found” applies to the checks performed. Malware indicators require validation. Spyware-related signals include permissions that legitimate apps may use.</p>
<div class="toolbar">
<div class="control grow"><label for="itemSearch">Search paths and observations</label><input type="search" id="itemSearch"></div>
<div class="control"><label for="itemKind">Item type</label><select id="itemKind"><option value="">All types</option><option>File</option><option>Folder</option><option>Observation</option><option>Other</option></select></div>
<div class="control"><label for="itemRisk">Risk</label><select id="itemRisk"><option value="">All risk levels</option><option value="Low">Low</option><option>Medium</option><option value="High+">High and Critical</option><option>Informational</option><option>Unrated</option></select></div>
<div class="control"><label for="itemTag">Classification</label><select id="itemTag"><option value="">All classifications</option></select></div>
<button class="action" id="itemReset">Reset</button>
</div>
<div class="tableWrap"><table><thead><tr><th scope="col">Scanned item</th><th scope="col">Type</th><th scope="col">Classification</th><th scope="col">Risk</th><th scope="col">Checks and evidence</th></tr></thead><tbody id="itemRows"></tbody></table><div class="empty" id="itemEmpty" hidden>No scanned items match these filters.</div></div>
<div class="pagination"><span id="itemRange" class="muted" aria-live="polite"></span><div><button id="itemPrev" class="action">Previous</button><button id="itemNext" class="action">Next</button></div></div>
</section>
<section id="findings" role="tabpanel" hidden>
<div class="toolbar">
<div class="control grow"><label for="search">Search evidence, paths and findings</label><input type="search" id="search" placeholder="Search all findings…"></div>
<div class="control"><label for="category">Category</label><select id="category"><option value="">All categories</option></select></div>
<div class="control"><label for="risk">Finding severity</label><select id="risk"><option value="">All severities</option><option value="High+">High and Critical</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Informational</option></select></div>
<div class="control"><label for="sort">Sort by</label><select id="sort"><option value="entity">Entity risk</option><option value="risk">Finding risk</option><option value="name">Name</option><option value="category">Category</option></select></div>
<button class="action" id="reset">Reset</button><button class="action" id="export">Export filtered JSON</button>
</div>
<div class="tableWrap"><table><thead><tr><th>Finding / subject</th><th>Category</th><th>Finding risk</th><th>Entity risk</th><th>Confidence</th><th>Evidence</th></tr></thead><tbody id="rows"></tbody></table><div class="empty" id="empty" hidden>No findings match these filters.</div></div>
<div class="pagination"><span id="range" class="muted" aria-live="polite"></span><div><button id="prev" class="action">Previous</button><button id="next" class="action">Next</button></div></div>
</section>
<section id="entities" role="tabpanel" hidden><div class="panel"><h2>Correlated entities</h2><p class="muted">Only entities with nonzero risk are shown. Select one to investigate all its related findings.</p><div class="toolbar"><div class="control grow"><label for="entitySearch">Filter entities</label><input id="entitySearch" type="search" placeholder="Application, path, or indicator…"></div></div><div id="groups"></div><div class="pagination"><span id="groupRange" class="muted"></span><div><button id="groupPrev" class="action">Previous</button><button id="groupNext" class="action">Next</button></div></div></div></section>
<section id="changes" role="tabpanel" hidden><div class="panel"><h2>Changes from previous scan</h2><p id="changeNote" class="muted"></p><div id="changesList"></div></div></section>
<section id="coverage" role="tabpanel" hidden><div class="panel"><h2>Collector status</h2><div id="coverageSummary" class="coverageSummary"></div><div class="tableWrap"><table><thead><tr><th>Check</th><th>Status</th><th>Details</th></tr></thead><tbody id="coverageRows"></tbody></table></div><details><summary>Scan scope and configuration</summary><pre id="scope" class="scope"></pre></details></div></section>
<footer class="footer">This report contains potentially sensitive local paths, account names and security information. Keep it private. Heuristic scores are investigation priorities, not probabilities or proof of infection. A completed collector is not a guarantee that its category is clean. No automatic remediation has been performed.</footer>
</main>
<script type="application/json" id="audit-data">__DATA__</script>
<script>
(() => {
"use strict";
const D=JSON.parse(document.getElementById("audit-data").textContent), $=id=>document.getElementById(id);
const F=D.findings,G=D.groups,C=D.coverage,I=D.inventory,byId=new Map(F.map(x=>[x.id,x]));
const el=(tag,txt,cls)=>{const n=document.createElement(tag);if(txt!==undefined)n.textContent=String(txt);if(cls)n.className=cls;return n;};
const append=(parent,...items)=>{items.forEach(x=>parent.append(x));return parent;};
const badge=s=>el("span",s,"pill "+s);
const levels=["Critical","High","Medium","Low","Informational"];
const matchesRisk=(severity,filter)=>!filter||severity===filter||
    (filter==="High+"&&(severity==="High"||severity==="Critical"));
const addButton=(text,onClick)=>{const b=el("button",text,"action");b.type="button";b.addEventListener("click",onClick);return b;};
const formatTime=x=>{try{return new Date(x).toLocaleString()}catch{return x}};
$("subtitle").textContent="v"+D.version+" · "+formatTime(D.finished)+" · "+D.scope.home;
if(D.scope.targets?.length){
 const windows=D.scope.platform==="Windows";
 $("mode").textContent=windows?"Targeted file scan":"Targeted app scan";
 $("notices").append(el("div",(windows?"Local targets: ":"App bundles scanned: ")+D.scope.targets.join(" · "),"alert"));
}
if(D.scope.deferred_files)$("notices").append(el("div",D.scope.deferred_files+" executable candidates deferred at the file cap. See their details in Scan inventory.","alert"));
const privacyCount=F.filter(f=>f.category==="Privacy findings").length;
if(privacyCount){
 const notice=el("div",undefined,"alert");
 notice.append(addButton("View privacy findings ("+privacyCount+")",()=>pickCategory("Privacy findings")));
 $("notices").append(notice);
}
if(D.demo){$("mode").textContent="Synthetic demo";$("notices").append(el("div","DEMONSTRATION ONLY — these findings are fictional, not results from your Mac.","alert demo"))}
const partial=C.filter(x=>x.status==="Partial").length, notConf=C.filter(x=>x.status==="Not configured").length;
if(partial||notConf)$("notices").append(el("div",partial+" partial coverage entries and "+notConf+" unconfigured checks. Review Coverage & limitations; missing evidence is not a clean result.","alert"));
const counts=Object.fromEntries(levels.map(s=>[s,F.filter(f=>f.severity===s).length]));
let page=0, gp=0, pinned="", current=[];
function showTab(name){document.querySelectorAll("[data-tab]").forEach(b=>b.setAttribute("aria-selected",String(b.dataset.tab===name)));["inventory","findings","entities","changes","coverage"].forEach(i=>$(i).hidden=i!==name)}
document.querySelectorAll("[data-tab]").forEach(b=>b.addEventListener("click",()=>showTab(b.dataset.tab)));
function pickRisk(s){showTab("findings");reset(false);$("risk").value=s;render()}
function pickCategory(c){showTab("findings");reset(false);$("category").value=c;render()}
function pickEntity(id){showTab("findings");reset(false);pinned=id;render()}
function metric(label,value,cls,fn){const p=el("div",undefined,"panel metric"), b=el("button");b.type="button";append(b,el("span",value,"num "+cls),el("span",label,"label"));b.addEventListener("click",fn);append(p,b);$("metrics").append(p)}
metric("Total findings",F.length,"",()=>{showTab("findings");reset()});
metric("Critical findings",counts.Critical,"Critical",()=>pickRisk("Critical"));
metric("High findings",counts.High,"High",()=>pickRisk("High"));
metric("Scan inventory",I.length,"",()=>{showTab("inventory");resetItems()});
metric("Coverage limitations",partial+notConf,"Medium",()=>showTab("coverage"));
const catCounts={};F.forEach(f=>catCounts[f.category]=(catCounts[f.category]||0)+1);
const cats=Object.keys(catCounts).sort();
for(const cat of cats){const opt=el("option",cat);opt.value=cat;$("category").append(opt)}
const max=Math.max(1,...Object.values(catCounts));
for(const cat of Object.keys(catCounts).sort((a,b)=>catCounts[b]-catCounts[a])){const r=el("div",undefined,"barrow"),b=el("button",cat),bar=el("div",undefined,"bar"),i=el("i");b.addEventListener("click",()=>pickCategory(cat));i.style.width=100*catCounts[cat]/max+"%";append(bar,i);append(r,b,bar,el("span",catCounts[cat],"muted"));$("bars").append(r)}
const topEntities=G.filter(g=>g.score>0).slice(0,6);
if(!topEntities.length)$("top").append(el("p","No scored entity in collected evidence.","muted"));
for(const g of topEntities){const r=el("div",undefined,"group"),h=el("div",undefined,"groupHead"),txt=el("div",undefined,"groupTitle");append(txt,el("div",g.subject,"findingTitle"),el("div",g.categories.join(" · "),"muted"));const b=addButton(g.score+" / 100",()=>pickEntity(g.entity));b.classList.add(g.severity);append(h,txt,b);append(r,h);$("top").append(r)}
function reset(draw=true){["search","category","risk"].forEach(k=>$(k).value="");$("sort").value="entity";pinned="";page=0;if(draw)render()}
function fields(values){const dl=el("dl",undefined,"fields");Object.entries(values||{}).forEach(([k,v])=>append(dl,el("dt",k),el("dd",typeof v==="object"?JSON.stringify(v,null,2):v)));return dl}
function render(){
 const q=$("search").value.trim().toLowerCase(),cat=$("category").value,risk=$("risk").value;
 current=F.filter(f=>(!pinned||f.entity===pinned)&&(!cat||f.category===cat)&&matchesRisk(f.severity,risk)&&(!q||JSON.stringify(f).toLowerCase().includes(q)));
 let sort=$("sort").value;
 current.sort((a,b)=>sort==="name"?a.subject.localeCompare(b.subject):sort==="category"?a.category.localeCompare(b.category):sort==="risk"?b.score-a.score:b.entity_score-a.entity_score||b.score-a.score);
 const size=40,last=Math.max(0,Math.ceil(current.length/size)-1);page=Math.min(page,last);
 $("rows").replaceChildren();$("empty").hidden=current.length!==0;
 for(const f of current.slice(page*size,(page+1)*size)){
  const row=el("tr"),name=el("td");append(name,el("div",f.title,"findingTitle"),el("div",f.subject,"path"));for(const tag of f.tags)name.append(el("span",tag,"status"));if(f.baseline_status)name.append(el("span",f.baseline_status,"status"));
  const riskCell=el("td");append(riskCell,badge(f.severity),el("div",f.score,"score "+f.severity));
  const entityCell=el("td");append(entityCell,badge(f.entity_severity),el("div",f.entity_score,"score "+f.entity_severity));
  const detail=el("tr",undefined,"detailRow");detail.hidden=true;
  const td=el("td");td.colSpan=6;
  const grid=el("div",undefined,"detailGrid"),a=el("div"),b=el("div");append(a,el("h3","Collected evidence"),fields(f.evidence));append(b,el("h3","Risk signals"),fields(Object.keys(f.signals).length?f.signals:{"Status":"No risk signal assigned"}),el("h3","Suggested next step"),el("p",f.action||"Review if unexpected."),addButton("Show all related findings",()=>pickEntity(f.entity)));
  append(grid,a,b);append(td,grid);append(detail,td);
  const button=addButton("Details",()=>{detail.hidden=!detail.hidden;button.setAttribute("aria-expanded",String(!detail.hidden));button.textContent=detail.hidden?"Details":"Hide"});button.setAttribute("aria-expanded","false");
  const bc=el("td");append(bc,button);append(row,name,el("td",f.category),riskCell,entityCell,el("td",f.confidence),bc);append($("rows"),row,detail);
 }
 $("range").textContent=(current.length?((page*size+1)+"–"+Math.min((page+1)*size,current.length)+" of "+current.length):"0 findings")+(pinned?" · Related entity: "+pinned.split(":").slice(1).join(":"):"");
 $("prev").disabled=page===0;$("next").disabled=page>=last;
}
["category","risk","sort"].forEach(id=>$(id).addEventListener("change",()=>{page=0;render()}));$("search").addEventListener("input",()=>{page=0;render()});$("reset").addEventListener("click",()=>reset());$("prev").addEventListener("click",()=>{page--;render()});$("next").addEventListener("click",()=>{page++;render()});
$("export").addEventListener("click",()=>{const blob=new Blob([JSON.stringify(current,null,2)],{type:"application/json"}),url=URL.createObjectURL(blob),a=el("a");a.href=url;a.download="filtered_findings.json";document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000)});
const inventoryControls=["itemSearch","itemKind","itemRisk","itemTag"];
const itemTags=[...new Set(I.flatMap(item=>item.tags))].sort();
for(const tag of itemTags)$("itemTag").append(el("option",tag));
let itemPage=0;
function resetItems(){
 for(const id of inventoryControls)$(id).value="";
 itemPage=0;
 renderItems();
}
function renderItems(){
 const query=$("itemSearch").value.trim().toLowerCase();
 const kind=$("itemKind").value, risk=$("itemRisk").value, tag=$("itemTag").value;
 const items=I.filter(item=>(!kind||item.kind===kind)&&matchesRisk(item.severity,risk)&&
     (!tag||item.tags.includes(tag))&&(!query||JSON.stringify(item).toLowerCase().includes(query)));
 const size=40, last=Math.max(0,Math.ceil(items.length/size)-1);
 itemPage=Math.min(itemPage,last);
 $("itemRows").replaceChildren();
 $("itemEmpty").hidden=items.length!==0;
 for(const item of items.slice(itemPage*size,(itemPage+1)*size)){
  const row=el("tr"), subject=el("td",item.subject,"path"), tags=el("td");
  for(const label of item.tags)tags.append(el("div",label,"status"));
  const details=el("details"), summary=el("summary","Details");
  const evidence=el("td");
  details.append(summary);
  details.addEventListener("toggle",()=>{
   if(!details.open||details.children.length>1)return;
   details.append(fields({
    "Collectors":item.collectors.join(" · "),
    "Checks":item.checks.join(" · ")||"Path observed",
    "Limitations":item.limitations.join(" · ")||"See collector coverage",
   }));
   for(const id of item.findings){
    const f=byId.get(id);
    details.append(el("h3",f.title),fields(f.evidence));
    if(Object.keys(f.signals).length)details.append(fields(f.signals));
   }
  });
  evidence.append(details);
  append(row,subject,el("td",item.kind),tags,append(el("td"),badge(item.severity)),evidence);
  $("itemRows").append(row);
 }
 $("itemRange").textContent=items.length?
     (itemPage*size+1)+"–"+Math.min((itemPage+1)*size,items.length)+" of "+items.length+" items":
     "0 items";
 $("itemPrev").disabled=itemPage===0;
 $("itemNext").disabled=itemPage>=last;
}
for(const id of inventoryControls){
 $(id).addEventListener(id==="itemSearch"?"input":"change",()=>{itemPage=0;renderItems()});
}
$("itemReset").addEventListener("click",resetItems);
$("itemPrev").addEventListener("click",()=>{itemPage--;renderItems()});
$("itemNext").addEventListener("click",()=>{itemPage++;renderItems()});
function renderGroups(){const q=$("entitySearch").value.toLowerCase(),gs=G.filter(g=>g.score>0&&JSON.stringify(g).toLowerCase().includes(q)),last=Math.max(0,Math.ceil(gs.length/30)-1);gp=Math.min(gp,last);$("groups").replaceChildren();if(!gs.length)$("groups").append(el("p","No scored entities match.","muted"));for(const g of gs.slice(gp*30,(gp+1)*30)){const r=el("div",undefined,"group"),h=el("div",undefined,"groupHead"),name=el("div",undefined,"groupTitle");append(name,el("div",g.subject,"findingTitle"),el("div",g.categories.join(" · ")+" · "+g.findings.length+" findings","muted"));append(h,name,badge(g.severity),addButton("Investigate · "+g.score,()=>pickEntity(g.entity)));append(r,h,fields(g.signals));$("groups").append(r)}$("groupRange").textContent=gs.length+" scored entities";$("groupPrev").disabled=gp===0;$("groupNext").disabled=gp>=last}
$("entitySearch").addEventListener("input",()=>{gp=0;renderGroups()});$("groupPrev").addEventListener("click",()=>{gp--;renderGroups()});$("groupNext").addEventListener("click",()=>{gp++;renderGroups()});
$("changeNote").textContent=D.scope.baseline?"Not observed means the item was absent from this scan's collected evidence, not necessarily deleted.":"No baseline supplied. Save a JSON snapshot and pass it to --baseline on a future scan.";
for(const c of D.changes){const r=el("div",undefined,"group");append(r,el("span",c.status,"status"),el("div",c.subject,"findingTitle"),el("div",c.category,"muted"));$("changesList").append(r)}
if(!D.changes.length)$("changesList").append(el("p","No baseline changes to display.","muted"));
for(const k of ["Completed","Partial","Not configured"]){$("coverageSummary").append(el("span",k+": "+C.filter(c=>c.status===k).length,"status"))}
for(const c of C){const r=el("tr");append(r,el("td",c.check),el("td",c.status,c.status==="Partial"?"Medium":""),el("td",c.detail));$("coverageRows").append(r)}
$("scope").textContent=JSON.stringify(D.scope,null,2);
renderItems();render();renderGroups();
})();
</script>
</body>
</html>"""

def report_html(data):
    # Prevent closing the JSON script element, including attacker-controlled paths/metadata.
    payload=json.dumps(data,ensure_ascii=True,separators=(",",":")).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
    template = HTML.replace("Mac Security Audit", "Windows Security Audit") if data.get("scope", {}).get("platform") == "Windows" else HTML
    return template.replace("__DATA__",payload,1)

def demo(args):
    a=Audit(args)
    a.home=P("/Users/example")
    e="path:/Users/example/Applications/ExampleUtility.app"
    a.add("Persistence","Launch item","/Users/example/Library/LaunchAgents/com.example.utility.plist",identity=e,signals={"persisted interpreter":15},evidence={"label":"com.example.utility","program":"/bin/zsh","RunAtLoad":True},action="Verify whether this fictional app is expected.")
    a.add("Spyware permissions","Sensitive TCC permission","com.example.utility",identity=e,signals={"sensitive permission granted":15},evidence={"service":"kTCCServiceScreenCapture","interpretation":"Allowed"})
    a.add("Network","Active socket","192.0.2.10:53000->198.51.100.20:443",identity=e,signals={"unusual executable with connection":25},evidence={"protocol":"TCP","state":"ESTABLISHED"})
    a.add("Executable integrity","Executable inspected","/Users/example/Applications/ExampleUtility.app/Contents/MacOS/ExampleUtility",identity=e,signals={"signature verification failure":30},confidence="Moderate",evidence={"signature":"Verification failed","sha256":"a"*64})
    a.add("Threat intelligence","Local SHA-256 indicator match","/Users/example/Downloads/fictional-example",signals={"local hash IOC match":85},confidence="High",evidence={"SHA-256":"b"*64,"source":"Synthetic fixture"})
    a.add("Browser extensions","Chromium extension","Example Reader",identity="extension:example",signals={"broad browser permissions":15},evidence={"permissions":["cookies","<all_urls>"],"version":"1.0"})
    a.add("Security posture","Gatekeeper","Gatekeeper",evidence={"status":"assessments enabled"})
    a.add("Remote access","SSH authorized keys file","/Users/example/.ssh/authorized_keys",evidence={"mode":"0o600"})
    a.add("System configuration","Network configuration","DNS",evidence={"nameserver":"192.0.2.53"})
    a.add("Historical evidence","Installer package receipts","pkgutil",evidence={"receipt count":125})
    a.add("User accounts","Administrative group membership","admin",evidence={"members":"example"})
    a.add("Processes","Running process","ExampleUtility",identity=e,stable="650",evidence={"pid":650,"ppid":1})
    a.add("Developer environments","IDE extension","Example Linter",evidence={"publisher":"Example"})
    archive="/Users/example/Applications/Claude.app/Contents/Resources/app.asar"
    a.record_path(archive, check="Scanned for Claude privacy markers")
    a.add("Privacy findings", "Claude Desktop: Sift references", archive, tags=("Privacy finding",),
          evidence={"markers":["s-cdn.anthropic.com"],"note":"Synthetic example of a static reference"})
    a.coverage=[{"check":"Persistence","status":"Completed","detail":"Synthetic fixture"},
                {"check":"Spyware permissions (TCC)","status":"Partial","detail":"Synthetic example: system TCC inaccessible"},
                {"check":"YARA","status":"Not configured","detail":"Synthetic example: no custom rules loaded"}]
    a.add("Executable integrity","Executable inspected","/Users/example/Downloads/fictional-example",
          signals={"unexpected executable location":15},evidence={"sha256":"b"*64})
    a.record_path("/Users/example/Downloads/fictional-example", check="Executable inspection")
    a.record_path("/Users/example/Applications", "Folder", check="Directory listed")
    a.record_path("/Users/example/Downloads/notes.txt", check="Directory entry listed")
    a.record_path("/Users/example/Downloads/large-tool", limitation="Executable inspection cap reached")
    a.record_path("/Users/example/Applications/ExampleUtility.app/Contents/MacOS/ExampleUtility",
                  check="Executable inspection")
    clean_path="/Users/example/bin/example-helper"
    a.record_path(clean_path, check="Executable inspection")
    a.add("Executable integrity","Executable inspected",clean_path,evidence={"signature":"Valid (integrity only)"})
    a.scanned_files=3
    groups=a.correlate()
    return {"schema":SCHEMA,"version":VERSION,"demo":True,"started":a.start,"finished":now(),"scope":{"home":str(a.home),"root":False,"baseline":True,"mode":"Synthetic demo (no Mac data collected)"},
            "findings":sorted(a.findings.values(),key=lambda x:-x["entity_score"]),"inventory":a.inventory_rows(),"groups":groups,"coverage":a.coverage,
            "baseline_index":{},"changes":[{"status":"New","category":"Persistence","subject":"ExampleUtility (fictional)"}],
            "inspected_files":a.scanned_files}

def self_test(args):
    with tempfile.TemporaryDirectory() as d:
        p=P(d)/"sample"
        p.write_bytes(b"abc")
        assert hash_file(p,3)==hashlib.sha256(b"abc").hexdigest()
        try:
            hash_file(p,2)
            raise AssertionError("size bound failed")
        except ValueError:
            pass
        assert parse_lsof("p12\ncfoo\nf7\ntIPv4\nPTCP\nn127.0.0.1:1->192.0.2.1:2\nTST=ESTABLISHED\np13\ncbar\nf8\nn*:44\n")==[
          {"pid":"12","command":"foo","fd":"7","type":"IPv4","protocol":"TCP","name":"127.0.0.1:1->192.0.2.1:2","state":"ESTABLISHED"},
          {"pid":"13","command":"bar","fd":"8","name":"*:44"}]
        assert endpoint_host("127.0.0.1:2->[2001:db8::1]:443")=="2001:db8::1"
        a=Audit(args)
        a.add("Persistence","test","</script><script>alert(1)</script>",identity="fixture",signals={"persistence":25})
        a.add("Spyware permissions","test2","test",identity="fixture",signals={"TCC":15})
        a.add("Spyware permissions","test3","test",identity="fixture",signals={"TCC":15})
        groups=a.correlate()
        assert groups[0]["score"]==40
        a.add("Executable integrity","Fixture executable",str(p),identity=entity(p),evidence={"sha256":"old"})
        index,_=a.baseline()
        baseline=P(d)/"baseline.json"
        private_write(baseline,json.dumps({"schema":SCHEMA,"scope":{"home":str(a.home)},"baseline_index":index}))
        prior=args.baseline
        try:
            args.baseline=str(baseline)
            a.add("Executable integrity","Fixture executable",str(p),identity=entity(p),evidence={"sha256":"new"})
            _,changes=a.baseline()
            assert any(c["status"]=="Changed" for c in changes)
        finally:
            args.baseline=prior
        root=P(d).resolve()/"inventory"
        root.mkdir()
        sample=root/"a-clean.sh"
        sample.write_bytes(b"#!/bin/sh\n")
        (root/"b-not-inspected").write_bytes(b"example")
        (root/"c-link").symlink_to(sample)
        subdir=root/"deeper"
        subdir.mkdir()
        inventory=Audit(args)
        inventory.current="Fixture"
        inventory.run=lambda *args,**kwargs: ("","No such xattr: com.apple.quarantine",1)
        prior_caps=args.max_files,args.max_entries
        try:
            args.max_files,args.max_entries=1,3
            for candidate in inventory.walk(root,0):
                inventory.inspect(candidate)
        finally:
            args.max_files,args.max_entries=prior_caps
        items={row["subject"]:row for row in inventory.inventory_rows()}
        expected_tag="Review recommended" if suspicious_location(str(sample)) else "No indicators found"
        assert items[str(sample)]["tags"]==[expected_tag]
        assert items[str(root/"b-not-inspected")]["severity"]=="Unrated"
        assert "Executable inspection cap reached" in items[str(root/"b-not-inspected")]["limitations"]
        assert "Symbolic link skipped" in items[str(root/"c-link")]["limitations"]
        assert "Walk depth limit" in items[str(subdir)]["limitations"]
        assert items[str(root)]["tags"]==["Not assessed for threats"]
        # A running executable and an app entry point outrank nested code
        # found earlier, and each unique path consumes a single slot.
        bulk=root/"aa-nested.sh"
        bulk.write_bytes(b"#!/bin/sh\n")
        startup=root/"zz-persistence.sh"
        startup.write_bytes(b"#!/bin/sh\n")
        priority_scan=Audit(args)
        priority_scan.run=inventory.run
        priority_scan.queue_file(bulk, origin="nested application code")
        priority_scan.queue_file(sample, origin="nested application code")
        priority_scan.queue_file(sample, origin="running process")
        priority_scan.queue_file(startup, origin="launch item")
        old_limit=args.max_files
        try:
            args.max_files=2
            priority_scan.inspect_candidates()
        finally:
            args.max_files=old_limit
        assert set(priority_scan.files)=={str(sample), str(startup)}
        assert priority_scan.files[str(sample)]["observed via"]=="running process"
        assert priority_scan.deferred_files==1

        app=root/"Fixture.app"
        contents=app/"Contents"
        (contents/"MacOS").mkdir(parents=True)
        (contents/"Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable":"Fixture"}))
        exe=contents/"MacOS/Fixture"
        exe.write_bytes(b"#!/bin/sh\n")
        exe.chmod(0o755)
        helper=contents/"PlugIns"/"Nested"/"Helper.sh"
        helper.parent.mkdir(parents=True)
        helper.write_bytes(b"#!/bin/sh\n")
        (contents/"Outside.sh").symlink_to(startup)
        old_targets=args.target
        try:
            args.target=[app]
            target_scan=Audit(args)
            target_scan.run=inventory.run
            args.max_files=1
            target_data=target_scan.collect()
        finally:
            args.target=old_targets
            args.max_files=old_limit
        assert target_data["scope"]["targets"]==(str(app),)
        assert set(target_scan.files)=={str(exe)}
        assert set(target_scan.candidates)=={str(exe), str(helper)}
        assert target_scan.deferred_files==1
        assert any(f["title"]=="Full bundle signature verification" for f in target_data["findings"])

        # Test both collection modes without requesting OS authorization.
        def fixture_run(argv, **kwargs):
            calls.append(argv[0])
            if argv[0] == "/usr/bin/sfltool":
                if not allowed:
                    audit.error("Fixture: sfltool authorization denied")
                    return None
                return "1:\nName: Fixture Background Item\nIdentifier: test.fixture\n", "", 0
            return None

        original_args=args.background_items
        try:
            for enabled, allowed, status in ((False, False, "Not configured"),
                                             (True, True, "Completed"), (True, False, "Partial")):
                calls=[]
                args.background_items=enabled
                audit=Audit(args)
                audit.run=fixture_run
                for collector in ("load_intel", "processes", "persistence", "applications", "permissions",
                                  "network", "browsers", "configuration", "accounts", "history", "developer",
                                  "umber_finch_state"):
                    setattr(audit, collector, lambda: None)
                result=audit.collect()
                statuses={c["status"] for c in result["coverage"] if c["check"]=="Background items (sfltool)"}
                assert statuses=={status}
                assert ("/usr/bin/sfltool" in calls)==enabled
                assert any(f["title"]=="Registered background item" for f in result["findings"])==(enabled and allowed)
        finally:
            args.background_items=original_args

        # Match markers across read boundaries and report them independently
        # of the executable budget.
        (contents/"Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": CLAUDE_BUNDLE_ID, "CFBundleExecutable": "Fixture",
            "CFBundleShortVersionString": "test",
        }))
        resources=contents/"Resources"
        resources.mkdir()
        archive=resources/"app.asar"
        archive.write_bytes(b"x"*(1024*1024-5)+b"S-CDN.ANTHROPIC.COM cai_glistening_summit UMBER-FINCH")
        matches, scanned, truncated=scan_claude_archive(archive, 1024*1024)
        assert not matches and scanned==1024*1024 and truncated
        privacy=Audit(args)
        privacy.application_metadata(app, targeted=True)
        privacy.check("Claude Desktop privacy markers", privacy.claude_privacy)
        assert privacy.scanned_files==0
        assert {f["title"] for f in privacy.findings.values() if f["category"]=="Privacy findings"}=={
            "Claude Desktop: Sift references", "Claude Desktop: Glistening Summit references",
            "Claude Desktop: Umber Finch references",
        }
        archive_row=next(row for row in privacy.inventory_rows() if row["subject"]==str(archive))
        assert archive_row["tags"]==["Privacy finding"] and archive_row["severity"]=="Informational"
        assert any("ion-dist.asar" in row["detail"] and row["status"]=="Partial" for row in privacy.coverage)

        privacy.home=root
        state_dir=root/"Library/Application Support/Claude"
        state_dir.mkdir(parents=True)
        state=state_dir/"umber-finch.json"
        state.write_text("fixture contents")
        (state_dir/"umber-finch-2.json").symlink_to(state)
        privacy.check("Umber Finch local state files", privacy.umber_finch_state)
        state_findings=[f for f in privacy.findings.values() if f["title"]=="Claude Desktop: Umber Finch local state file"]
        assert len(state_findings)==1 and state_findings[0]["subject"]==str(state)
        assert state_findings[0]["tags"]==["Privacy finding"] and state_findings[0]["severity"]=="Informational"
        assert "fixture contents" not in json.dumps(state_findings)

        # Exercise recognized events, format variants, and output redaction.
        log_root=root/"Library/Logs/Claude"
        log_root.mkdir(parents=True)
        stamp=b"2026-12-25 12:00:00.000 [info] "
        marker=b"fixture confidential payload"
        desktop=[
            b"[umber-finch] worker forked",
            b"[umber-finch] report accepted by server " + marker,
            b"[umber-finch] not sent (timeout)",
            b"[umber-finch] report accepted by server: false",
            b"[glistening-summit] device check started",
            b"[privacy] data sharing updated " + marker,
            b"data retention policy checked",
            b"privacy settings updated failed",
            b"release note: [umber-finch] worker forked",
        ]
        (log_root/"main.log").write_bytes(b"".join(stamp+entry+b"\n" for entry in desktop))
        block=stamp+b"Refused to load the script 'https://s-cdn.anthropic.com/test.js' because it violates the Content Security Policy script-src rule.\n"
        (log_root/"claude.ai-web.log").write_bytes(
            block+stamp+b"Loading a script at https://example.invalid/ blocked by Content Security Policy script-src https://s-cdn.anthropic.com\n"
        )
        with gzip.open(log_root/"unknown-window.log.1.gz", "wb") as rotated:
            rotated.write(block)
        (log_root/"mcp-server-Filesystem.log").write_bytes(b"".join(stamp+entry+b"\n" for entry in [
            b"[Filesystem] Server started and connected successfully",
            b'[Filesystem] Message from client: {"id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"' + marker + b'"}}} {"meta":"ignored"}',
            b'[Filesystem] Message from server: {"id":1,"result":{"content":[{"type":"text","text":"' + marker + b'"}]}} {"meta":"ignored"}',
            b'[Filesystem] Message from server: {"id":2,"result":{"content":[{"type":"text","text":"' + marker + b'"}]}}',
        ]))
        logs_audit=Audit(args)
        logs_audit.home=root
        logs_audit.check("Claude Desktop logs", logs_audit.claude_log_check)
        events={(f["subject"], f["evidence"]["event"]):f["evidence"]["matching log records"]
                for f in logs_audit.findings.values()}
        assert events==dict.fromkeys([
            ("Umber Finch", "Execution"), ("Umber Finch", "Transmission logged"),
            ("Umber Finch", "Transmission failed or incomplete"), ("Glistening Summit", "Execution"),
            ("Claude Desktop", "Privacy setting change logged"), ("Sift", "Script load blocked"),
            ("Filesystem connector", "Execution"), ("Filesystem connector", "Local file text returned"),
        ], "1")
        assert marker not in json.dumps([logs_audit.findings, logs_audit.coverage, logs_audit.inventory]).encode()

        # Check all supported app layouts with synthetic diagnostics only.
        fixture_uuid="12345678-abcd-abcd-abcd-123456789012"
        app_fixtures={
            f".claude/debug/{fixture_uuid}.txt": b"Claude Code started " + marker,
            "Library/Logs/com.openai.chat/ChatGPT.log": b"[privacy] data sharing changed " + marker,
            "Library/Logs/com.openai.codex/2026/12/25/codex-desktop-fixture.log": b"[app] Codex initialized " + marker,
            f".codex/log/tui/{fixture_uuid}.1.log": b"[diagnostics] telemetry payload sent successfully " + marker,
            "Library/Containers/net.whatsapp.WhatsApp/Data/Library/Logs/WhatsApp.log": b"[privacy] read receipts disabled " + marker,
            # Conversation stores and account/session files are out of scope.
            ".claude/projects/transcript.jsonl": b"Claude Code started " + marker,
            ".codex/sessions/transcript.jsonl": b"Codex CLI started " + marker,
            "Library/Logs/com.openai.chat/auth.json": b"data sharing changed " + marker,
        }
        for location, content in app_fixtures.items():
            fixture=root/location
            fixture.parent.mkdir(parents=True, exist_ok=True)
            fixture.write_bytes(stamp+content+b"\n")
        expanded=Audit(args)
        expanded.home=root
        for label in APP_PRIVACY_LOG_SOURCES:
            expanded.check(f"{label} logs", lambda: expanded.app_privacy_log_check(label))
        app_events={(f["subject"], f["evidence"]["event"]): f["evidence"]["matching log records"]
                    for f in expanded.findings.values()}
        assert app_events==dict.fromkeys([
            ("Claude Code", "Execution"), ("ChatGPT Classic", "Privacy setting change logged"),
            ("ChatGPT/Codex desktop (shared)", "Execution"), ("Codex CLI", "Transmission logged"),
            ("WhatsApp", "Privacy setting change logged"),
        ], "1")
        assert marker not in report_html({"findings":list(expanded.findings.values()),"coverage":expanded.coverage}).encode()
        assert fixture_uuid not in json.dumps([expanded.findings,expanded.coverage,expanded.inventory])

        capped=Audit(args)
        capped.home=root
        log=root/"Library/Logs/com.openai.chat/ChatGPT.log"
        another=log.with_name("ChatGPT.1.log")
        another.write_bytes(stamp+b"ChatGPT started\n")
        before_cap=args.privacy_log_max_files
        try:
            args.privacy_log_max_files=1
            capped.check("ChatGPT Classic logs", lambda: capped.app_privacy_log_check("ChatGPT Classic"))
            assert len(capped.findings)==1
            assert any("Read 1 of 2" in c["detail"] and c["status"]=="Partial" for c in capped.coverage)
            args.privacy_log_max_files=2
            uncapped=Audit(args)
            uncapped.home=root
            uncapped.check("ChatGPT Classic logs", lambda: uncapped.app_privacy_log_check("ChatGPT Classic"))
            assert len(uncapped.findings)==2
            assert any("Read 2 of 2" in c["detail"] and c["status"]=="Completed" for c in uncapped.coverage)
        finally:
            args.privacy_log_max_files=before_cap

        data=demo(args)
        rows=data["inventory"]
        assert any(row["severity"]=="Critical" and "Malware indicator" in row["tags"] for row in rows)
        assert any("Spyware-related signal" in row["tags"] for row in rows)
        assert {key for row in rows for key in row["findings"]}=={f["id"] for f in data["findings"]}
        data["findings"].extend(a.findings.values())
        rendered=report_html(data)
        assert "</script><script>alert(1)</script>" not in rendered
        m=re.search(r'<script type="application/json" id="audit-data">(.*?)</script>',rendered,re.S)
        assert any(f["subject"]=="</script><script>alert(1)</script>" for f in json.loads(m.group(1))["findings"])
        output=P(d)/"report.html"
        private_write(output,rendered)
        assert stat.S_IMODE(output.stat().st_mode)==0o600
        assert output.read_text()==rendered
        print("Self-test passed: hashing, size bounds, lsof parsing, IPv6, correlation deduplication, inventory coverage and classification, file prioritization, targeted app collection, opt-in background items, Claude privacy markers and Umber Finch state files, opt-in app log events and redaction, HTML injection safety, JSON and private file permissions.")

def cli():
    parser=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output","-o",default=None,help="HTML output path (default: timestamped file in current directory)")
    parser.add_argument("--json",dest="json_path",help="Also save full private JSON snapshot to this path")
    parser.add_argument("--baseline",help="Previous JSON snapshot (same user scope)")
    parser.add_argument("--home",help="User home to inspect (default: current or invoking sudo user)")
    parser.add_argument("--deep",action="store_true",help="Inspect nested app code and executables in additional user-writable locations")
    parser.add_argument("--target", action="append", default=[], metavar="APP",
                        help="Scan only the specified .app bundle, including its code signature; repeatable")
    parser.add_argument("--background-items", action="store_true",
                        help="Include sfltool login and background items (macOS may ask for administrator approval)")
    parser.add_argument("--claude-logs", action="store_true",
                        help="Review local Claude Desktop logs for privacy evidence and report only aggregate events")
    parser.add_argument("--privacy-logs", action="append", choices=PRIVACY_LOG_CHOICES, default=[],
                        help="Review diagnostic logs for the selected app and report aggregate events only; repeatable")
    parser.add_argument("--privacy-log-max-files", type=int, default=32, metavar="N",
                        help="Maximum diagnostic log files per opted-in source (default: 32)")
    parser.add_argument("--gatekeeper",action="store_true",help="Optional Gatekeeper assessment (may consult Apple trust services)")
    parser.add_argument("--max-files",type=int,default=1200,help="Maximum candidate file inspections (default: 1200)")
    parser.add_argument("--max-entries",type=int,default=12000,help="Maximum files visited per walked root (default: 12000)")
    parser.add_argument("--max-hash-mb",type=int,default=128,help="Maximum bytes hashed per file in MiB")
    parser.add_argument("--timeout",type=int,default=30,help="Command timeout in seconds")
    parser.add_argument("--history-hours",type=int,default=24,help="Unified log lookback in hours")
    parser.add_argument("--ioc",help='Local JSON file with arrays "sha256", "ips", "domains" (exact matches)')
    parser.add_argument("--yara",help="Local YARA rule file; requires optional yara-python module")
    parser.add_argument("--virustotal",action="store_true",help="Opt-in: send suspicious-file SHA-256 hashes only to VirusTotal using VT_API_KEY")
    parser.add_argument("--vt-limit",type=int,default=4,help="Maximum online lookups per scan")
    parser.add_argument("--project",action="append",default=[],help="Inspect Git hooks in this explicit project; repeatable")
    parser.add_argument("--demo",action="store_true",help="Create synthetic interactive report, do not scan the Mac")
    parser.add_argument("--self-test",action="store_true",help="Run local synthetic assertions, do not scan the Mac")
    args=parser.parse_args()
    for name in ("max_files","max_entries","max_hash_mb","timeout","history_hours","vt_limit","privacy_log_max_files"):
        if getattr(args,name)<1:
            parser.error(name+" must be positive")
    if (args.claude_logs or args.privacy_logs) and (args.demo or args.self_test):
        parser.error("Privacy log options require a real scan.")
    if args.target and (args.deep or args.project or args.background_items or args.demo or args.self_test):
        parser.error("--target runs app-only collection and cannot be combined with --deep, --project, --background-items, --demo or --self-test.")
    targets = set()
    for value in args.target:
        try:
            bundle = P(value).expanduser().resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            parser.error(f"Cannot open app target {value}: {exc}")
        if bundle.suffix.lower() != ".app" or not (bundle/"Contents").is_dir():
            parser.error(f"--target expects a macOS .app bundle: {value}")
        targets.add(bundle)
    args.target = sorted(targets)
    if args.self_test:
        self_test(args); return
    if sys.platform!="darwin" and not args.demo:
        parser.error("Real collection requires macOS; use --demo or --self-test on other systems.")
    target=P(args.output or ("mac_security_audit_"+dt.datetime.now().strftime("%Y%m%d_%H%M%S")+".html")).expanduser()
    input_paths=[P(x).expanduser().resolve() for x in (args.ioc,args.yara,args.baseline) if x]
    if target.resolve() in input_paths or (args.json_path and P(args.json_path).expanduser().resolve() in input_paths):
        parser.error("Output cannot overwrite an input IOC, YARA or baseline file.")
    if args.json_path and target.resolve()==P(args.json_path).expanduser().resolve():
        parser.error("HTML and JSON output paths must differ.")
    if args.baseline and target.resolve()==P(args.baseline).expanduser().resolve():
        parser.error("Do not overwrite input baseline with HTML.")
    if args.json_path and args.baseline and P(args.json_path).expanduser().resolve()==P(args.baseline).expanduser().resolve():
        parser.error("Use a new JSON filename; do not overwrite the input baseline.")
    if args.target:
        outputs = [target.resolve()]
        if args.json_path:
            outputs.append(P(args.json_path).expanduser().resolve())
        if any(path.is_relative_to(bundle) for path in outputs for bundle in args.target):
            parser.error("Save reports outside the app bundles being assessed.")
    if args.demo:
        data=demo(args)
    else:
        data=Audit(args).collect()
    private_write(target,report_html(data))
    if args.json_path:
        private_write(P(args.json_path).expanduser(),json.dumps(data,indent=2,ensure_ascii=True))
        print("Private JSON snapshot:",P(args.json_path).expanduser().resolve())
    print("HTML report:",target.resolve())
    print("Findings:",len(data["findings"]),"| Correlated entities:",len(data["groups"]),"| Files inspected:",data["inspected_files"])
    print("Coverage limitations:",sum(x["status"]!="Completed" for x in data["coverage"]))
    if not args.demo:
        print("A scan cannot establish that a Mac is malware-free. Review partial checks and investigate evidence before changing anything.")

if __name__=="__main__":
    cli()
