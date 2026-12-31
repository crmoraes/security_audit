#!/usr/bin/env python3
"""Read-only Windows security snapshot. Keep mac_security_audit_v4.py beside this file for the shared report."""
import argparse
import base64
import ctypes
import datetime as dt
import ipaddress
import json
import ntpath
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile

from mac_security_audit_v4 import Audit, SCHEMA, hash_file, now, private_write, read_json, report_html

VERSION = "1.0.0"
EXECUTABLES = frozenset(".exe .com .dll .sys .scr .cpl .msi .ps1 .bat .cmd .vbs .vbe .js .jse .wsf .hta".split())
REPARSE = stat.FILE_ATTRIBUTE_REPARSE_POINT
COMMAND_PATH = re.compile(r'^"([^"]+)"|^(.+?\.(?:exe|com|dll|sys|scr|ps1|bat|cmd|vbs|js))(?=\s|$)', re.I)

PROCESSES = """Get-CimInstance Win32_Process -Property Name,ProcessId,ParentProcessId,ExecutablePath |
    Select-Object Name,ProcessId,ParentProcessId,ExecutablePath"""
SERVICES = """Get-CimInstance Win32_Service -Property Name,PathName,StartMode,State |
    Where-Object { $_.StartMode -eq 'Auto' -or $_.State -eq 'Running' } |
    Select-Object Name,PathName,StartMode,State"""
TASKS = """foreach ($task in (Get-ScheduledTask)) {
    if ([string]$task.State -eq 'Disabled') { continue }
    foreach ($action in $task.Actions) {
        [pscustomobject]@{ TaskName=$task.TaskName; TaskPath=$task.TaskPath; Execute=$action.Execute }
    }
}"""
CONNECTIONS = """Get-NetTCPConnection | Where-Object { [string]$_.State -in @('Listen','Established') } |
    ForEach-Object { [pscustomobject]@{
        LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort; RemoteAddress=$_.RemoteAddress;
        RemotePort=$_.RemotePort; OwningProcess=$_.OwningProcess; State=[string]$_.State
    }}"""
DEFENDER_STATUS = """Get-MpComputerStatus | Select-Object AMRunningMode,AntivirusEnabled,
    RealTimeProtectionEnabled,AntivirusSignatureAge"""
DEFENDER_HISTORY = """Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending |
    Select-Object -First 201 | ForEach-Object {
        [pscustomobject]@{ ThreatID=$_.ThreatID; DetectionID=[string]$_.DetectionID;
            Date=if ($_.InitialDetectionTime) { $_.InitialDetectionTime.ToUniversalTime().ToString('s')+'Z' };
            ActionSuccess=$_.ActionSuccess }
    }"""
ACTIVE_THREATS = "Get-MpThreat | Select-Object ThreatID,ThreatName,IsActive"
FIREWALL = """Get-NetFirewallProfile | ForEach-Object {
    [pscustomobject]@{ Name=$_.Name; Enabled=[string]$_.Enabled }
}"""
SIGNATURES = """foreach ($file in @($inputData)) {
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $file -ErrorAction Stop
        [pscustomobject]@{ Path=$file; Status=[string]$sig.Status;
            Publisher=if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } }
    } catch {
        [pscustomobject]@{ Path=$file; Status='Unavailable' }
    }
}"""


def windows_directory():
    value = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetWindowsDirectoryW(value, len(value))
    if not 0 < length < len(value):
        raise OSError("Windows directory unavailable")
    return Path(value.value)


def local_path(value):
    """Accept local drive paths and reject network/device paths and alternate data streams."""
    if not isinstance(value, str) or not value:
        return None
    value = os.path.expandvars(value).replace("/", "\\")
    drive, tail = ntpath.splitdrive(value)
    if not re.fullmatch(r"[A-Za-z]:", drive) or not tail.startswith("\\"):
        return None
    if any(char in tail for char in ':*?"<>|\x00'):
        return None
    return ntpath.normpath(value)


def command_executable(command, windows):
    if not isinstance(command, str):
        return None
    raw = command.strip()
    prefix = "\\SystemRoot\\"
    if raw.lower().startswith(prefix.lower()):
        raw = str(windows) + "\\" + raw[len(prefix):]
    match = COMMAND_PATH.match(raw)
    return local_path(match[1] or match[2]) if match else None


def path_identity(path):
    return "path:" + ntpath.normcase(str(path))


def local_stat(path):
    """Inspect path components without traversing junctions or symbolic links."""
    path = Path(path)
    if sys.platform == "win32":
        if local_path(str(path)) is None or ctypes.windll.kernel32.GetDriveTypeW(str(path.anchor)) not in (2, 3):
            raise OSError("path is not on a local fixed or removable drive")
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & REPARSE:
            raise OSError("a path component is a symbolic link or reparse point")
    return info


def make_powershell_query(body, data):
    # Serialize paths as data, independently of the PowerShell command.
    encoded = base64.b64encode(json.dumps(data).encode("utf-8")).decode("ascii")
    script = (
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
        "$WarningPreference='SilentlyContinue'; $InformationPreference='SilentlyContinue'; "
        "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); "
        "$inputData=ConvertFrom-Json -InputObject "
        f"([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}'))); "
        "$rows=@(& {\n" + body + "\n}); "
        "ConvertTo-Json -InputObject $rows -Depth 5 -Compress"
    )
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


class WindowsAudit(Audit):
    platform_name = "Windows"

    def __init__(self, args):
        super().__init__(args)
        self.windows = windows_directory() if sys.platform == "win32" else Path("C:/Windows")

    def query(self, body, data=None):
        system = self.windows/"System32"
        native = self.windows/"Sysnative"
        executable = system/"WindowsPowerShell/v1.0/powershell.exe"
        if native.is_dir():
            executable = native/"WindowsPowerShell/v1.0/powershell.exe"
        env = dict(os.environ)
        env["PSModulePath"] = str(system/"WindowsPowerShell/v1.0/Modules")
        env["PATH"] = os.pathsep.join(map(str, (system, self.windows)))
        command = [str(executable), "-NoLogo", "-NoProfile", "-NonInteractive",
                   "-EncodedCommand", make_powershell_query(body, data if data is not None else {})]
        try:
            with tempfile.TemporaryFile() as out:
                result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL,
                                        check=False, timeout=self.args.timeout, cwd=system, env=env)
                if result.returncode:
                    self.error(f"Windows query unavailable (exit {result.returncode}); the source may require access or a Windows feature.")
                    return []
                out.seek(0)
                raw = out.read(8_000_001)
            if len(raw) > 8_000_000:
                self.error("Windows query output exceeded its size limit.")
                return []
            rows = json.loads(raw.decode("utf-8-sig"))
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                raise ValueError("unexpected row format")
            return rows
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            self.error(f"Windows query unavailable ({type(exc).__name__}).")
            return []

    def candidate(self, value, source, tier=0):
        path = local_path(value)
        if not path:
            return None
        key = ntpath.normcase(path)
        current = self.candidates.get(key)
        if current is None or tier < current[0]:
            self.candidates[key] = (tier, path, source)
        self.record_path(Path(path), check=f"Candidate from {source}")
        return path

    def unusual_location(self, path):
        path = ntpath.normcase(path)
        return any(part in path for part in ("\\downloads\\", "\\appdata\\local\\temp\\", "\\users\\public\\", "\\$recycle.bin\\"))

    def process_inventory(self):
        hidden = 0
        for row in self.query(PROCESSES):
            pid = str(row.get("ProcessId"))
            path = self.candidate(row.get("ExecutablePath"), "running process")
            if path:
                self.pid_paths[pid] = path
            elif pid not in {"0", "4"}:
                hidden += 1
            signals = {"process in unusual location":20} if path and self.unusual_location(path) else {}
            self.add("Processes", "Running process", row.get("Name") or f"Process {pid}",
                     identity=path_identity(path) if path else "pid:"+pid, stable=pid, path=Path(path) if path else None,
                     evidence={"PID":pid,"parent PID":row.get("ParentProcessId"),"executable":path or "Unavailable"},
                     signals=signals)
        if hidden:
            self.error(f"{hidden} process executable paths were unavailable.")

    def record_persistence(self, title, name, executable, evidence):
        path = self.candidate(executable, title)
        signals = {"persistence in unusual location":35} if path and self.unusual_location(path) else {}
        self.add("Persistence", title, name, identity=path_identity(path) if path else None, stable=name,
                 evidence={**evidence, "executable":path or "Unresolved or not a local path"}, signals=signals,
                 action="Confirm the entry belongs to software you recognize.")

    def service_inventory(self):
        for row in self.query(SERVICES):
            self.record_persistence("Windows service", str(row.get("Name") or "Unknown service"),
                                    command_executable(row.get("PathName"), self.windows),
                                    {"start mode":row.get("StartMode"),"state":row.get("State")})

    def task_inventory(self):
        for row in self.query(TASKS):
            self.record_persistence("Scheduled task", str(row.get("TaskPath") or "")+str(row.get("TaskName") or "Unknown task"),
                                    local_path(row.get("Execute")), {"arguments":"Omitted"})

    def registry_items(self):
        import winreg

        for hive, label, views in (
            (winreg.HKEY_CURRENT_USER, "Current user", (0,)),
            (winreg.HKEY_LOCAL_MACHINE, "Local machine (64-bit)", (winreg.KEY_WOW64_64KEY,)),
            (winreg.HKEY_LOCAL_MACHINE, "Local machine (32-bit)", (winreg.KEY_WOW64_32KEY,)),
        ):
            for view in views:
                for name in ("Run", "RunOnce"):
                    key_path = "Software\\Microsoft\\Windows\\CurrentVersion\\"+name
                    try:
                        with winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ | view) as key:
                            total = winreg.QueryInfoKey(key)[1]
                            for index in range(min(total, self.args.max_entries)):
                                item, value, kind = winreg.EnumValue(key, index)
                                exe = command_executable(value, self.windows) if kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) else None
                                self.record_persistence("Registry startup entry", f"{label}/{name}/{item}", exe,
                                                        {"location":label+"/"+name,"arguments":"Omitted"})
                            if total > self.args.max_entries:
                                self.error(f"Entry limit reached in {label}/{name}.")
                    except FileNotFoundError:
                        continue
                    except OSError:
                        self.error(f"Could not fully read {label}/{name}.")

    def list_files(self, root, depth):
        try:
            info = local_stat(root)
        except FileNotFoundError:
            return
        except OSError:
            self.error(f"Path inaccessible or linked: {root}")
            return
        if stat.S_ISREG(info.st_mode):
            yield root
            return
        if not stat.S_ISDIR(info.st_mode):
            self.error(f"Not a file or directory: {root}")
            return
        def walk_error(_exc):
            self.error(f"A directory could not be read under {root}.")

        visited = 0
        for directory, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
            folder = Path(directory)
            self.record_path(folder, "Folder", check="Directory listed")
            descend = len(folder.relative_to(root).parts) < depth
            allowed = []
            for name in sorted(dirs):
                path = folder/name
                try:
                    info = path.lstat()
                except OSError:
                    self.record_path(path, "Folder", limitation="Directory unavailable")
                    self.error(f"Directory unavailable: {path}")
                    continue
                linked = stat.S_ISLNK(info.st_mode) or getattr(info,"st_file_attributes",0) & REPARSE
                self.record_path(path, "Folder", check="Directory entry listed",
                                 limitation="Linked directory skipped" if linked else "Walk depth limit" if not descend else None)
                if descend and not linked:
                    allowed.append(name)
            dirs[:] = allowed
            for name in sorted(files):
                if visited >= self.args.max_entries:
                    self.record_path(root, "Folder", limitation="Directory entry limit reached")
                    self.error(f"Directory entry limit reached: {root}")
                    return
                visited += 1
                path = folder/name
                self.record_path(path, check="Directory entry listed")
                yield path

    def startup_folders(self):
        relative = Path("Microsoft/Windows/Start Menu/Programs/Startup")
        for base in (self.home/"AppData/Roaming", self.windows.parent/"ProgramData"):
            for file in self.list_files(base/relative, 0):
                if file.suffix.lower() in EXECUTABLES:
                    self.record_persistence("Startup folder item", str(file), str(file), {})
                else:
                    self.record_path(file, limitation="Startup target not resolved")
                    self.add("Persistence", "Startup folder item", str(file), path=file,
                             evidence={"scope":"Directory inventory; shortcuts are not followed"})

    def network_inventory(self):
        for row in self.query(CONNECTIONS):
            local = f'{row.get("LocalAddress")}:{row.get("LocalPort")}'
            remote = f'{row.get("RemoteAddress")}:{row.get("RemotePort")}'
            state = row.get("State")
            pid = str(row.get("OwningProcess"))
            path = self.pid_paths.get(pid)
            wildcard = state == "Listen" and row.get("LocalAddress") in ("0.0.0.0", "::")
            signals = {"wildcard listener":10} if wildcard else {}
            if state == "Established" and self.ioc["ips"]:
                try:
                    host = str(ipaddress.ip_address(row.get("RemoteAddress")))
                except ValueError:
                    host = None
                if host in self.ioc["ips"]:
                    signals["local network IOC match"] = 75
            self.add("Network", "TCP listener" if state == "Listen" else "Established TCP connection", local,
                     identity=path_identity(path) if path else "pid:"+pid, stable=f"{pid}|{local}|{remote}",
                     evidence={"PID":pid,"remote endpoint":remote,"executable":path or "Unavailable"}, signals=signals)

    def browser_extensions(self):
        roots = ("Google/Chrome/User Data", "Microsoft/Edge/User Data", "BraveSoftware/Brave-Browser/User Data")
        broad = {"debugger", "nativeMessaging", "clipboardRead", "management", "<all_urls>", "*://*/*"}
        for relative in roots:
            root = self.home/"AppData/Local"/relative
            try:
                if not stat.S_ISDIR(local_stat(root).st_mode):
                    continue
                profiles = sorted(p for p in root.iterdir() if re.fullmatch(r"Default|Profile [0-9]+", p.name))
            except FileNotFoundError:
                continue
            except OSError:
                self.error(f"Browser profile inventory unavailable: {root}")
                continue
            for profile in profiles:
                for path in self.list_files(profile/"Extensions", 2):
                    if path.name.lower() != "manifest.json":
                        continue
                    try:
                        if not stat.S_ISREG(local_stat(path).st_mode):
                            raise ValueError("not a regular manifest")
                        with path.open("rb") as handle:
                            raw = handle.read(1024 * 1024 + 1)
                        if len(raw) > 1024 * 1024:
                            raise ValueError("manifest exceeds size limit")
                        manifest = json.loads(raw.decode("utf-8-sig"))
                        if not isinstance(manifest, dict):
                            raise ValueError("manifest is not an object")
                    except (OSError, ValueError, RecursionError):
                        self.record_path(path, limitation="Extension manifest unavailable")
                        self.error(f"Could not inspect browser extension manifest: {path}")
                        continue
                    risky = set()
                    for key in ("permissions","host_permissions"):
                        values = manifest.get(key)
                        if isinstance(values, list):
                            risky.update(value for value in values if isinstance(value, str) and value in broad)
                    self.record_path(path, check="Browser extension manifest inspected")
                    self.add("Browser extensions", "Chromium extension manifest", manifest.get("name") or path.parent.parent.name,
                             path=path, identity=path_identity(path),
                             evidence={"manifest":str(path),"version":manifest.get("version"),
                                       "broad permissions requested":sorted(risky),
                                       "scope":"Manifest only; enabled state and permission use were not assessed"},
                             signals={"broad browser permissions":15} if risky else {},
                             action="Review extensions and their access in the browser.")

    def defender_status(self):
        for row in self.query(DEFENDER_STATUS):
            disabled = row.get("RealTimeProtectionEnabled") is False
            self.add("Security posture", "Microsoft Defender status", "Microsoft Defender",
                     signals={"Defender real-time protection off":25} if disabled else {}, evidence=row,
                     action="Review the active antivirus provider and settings in Windows Security.")

    def defender_detections(self):
        known = {str(row.get("ThreatID")):row for row in self.query(ACTIVE_THREATS)}
        items = self.query(DEFENDER_HISTORY)
        if len(items) > 200:
            self.error("Only the 200 most recent Defender detection records are shown.")
        reported = set()
        for row in items[:200]:
            threat_id = str(row.get("ThreatID"))
            threat = known.get(threat_id, {})
            active = threat.get("IsActive")
            reported.add(threat_id)
            self.add("Threat intelligence", "Microsoft Defender detection", threat.get("ThreatName") or f"Defender threat {threat_id}",
                     stable=row.get("DetectionID") or row.get("Date"), identity="defender:"+threat_id,
                     signals={"Defender detection currently active":90} if active is True else {"Defender recorded a detection":45},
                     confidence="High",
                     evidence={"detection time":row.get("Date"),"currently active per Defender":active,
                               "action succeeded per Defender":row.get("ActionSuccess")},
                     action="Open Windows Security → Protection history to confirm current status.")
        for threat_id, threat in known.items():
            if threat.get("IsActive") is True and threat_id not in reported:
                self.add("Threat intelligence", "Active Microsoft Defender threat", threat.get("ThreatName") or f"Defender threat {threat_id}",
                         identity="defender:"+threat_id, signals={"Defender detection currently active":90},
                         confidence="High", action="Check Protection history in Windows Security.")

    def firewall(self):
        for row in self.query(FIREWALL):
            enabled = row.get("Enabled")
            # Some module versions serialize Enabled as a numeric enumeration.
            if enabled == 0 or str(enabled).lower() == "false":
                signals = {"firewall profile disabled":25}
            else:
                signals = {}
            self.add("Security posture", "Windows Firewall profile", row.get("Name") or "Firewall",
                     evidence={"enabled":enabled}, signals=signals)

    def load_indicators(self):
        if not self.args.ioc:
            return
        source = read_json(self.args.ioc)
        if not isinstance(source, dict):
            raise ValueError("IOC file must contain a JSON object")
        for name in ("sha256","ips"):
            values = source.get(name, [])
            if not isinstance(values, list):
                raise ValueError(f"IOC field {name} must be a list")
            for value in values:
                if not isinstance(value, str):
                    continue
                value = value.strip().lower()
                if name == "sha256":
                    if re.fullmatch(r"[a-f0-9]{64}", value):
                        self.ioc[name].add(value)
                else:
                    try:
                        self.ioc[name].add(str(ipaddress.ip_address(value)))
                    except ValueError:
                        continue

    def discover_files(self):
        if self.targets:
            roots = [Path(path) for path in self.targets]
        else:
            roots = [self.home/"Downloads", self.home/"AppData/Local/Temp"]
        for root in roots:
            found = False
            for file in self.list_files(root, 4):
                if file.suffix.lower() in EXECUTABLES:
                    found = bool(self.candidate(str(file), "targeted scan" if self.targets else "deep discovery", 1)) or found
            if self.targets and not found:
                self.error(f"No supported executable or script was discovered at {root}.")

    def inspect_candidates(self):
        ordered = sorted(self.candidates.values(), key=lambda item: (item[0], not self.unusual_location(item[1]), ntpath.normcase(item[1])))
        paths = []
        for _, value, source in ordered:
            path = Path(value)
            try:
                info = local_stat(path)
                if not stat.S_ISREG(info.st_mode):
                    raise OSError("not a regular file")
            except OSError:
                self.record_path(path, limitation="Unavailable, non-local, linked, or non-regular file")
                continue
            if len(paths) >= self.args.max_files:
                self.deferred_files += 1
                self.record_path(path, limitation="Executable inspection cap reached")
            else:
                paths.append((path, source, info.st_size))
        if self.deferred_files:
            self.error(f"Executable inspection cap reached: {self.deferred_files} candidates deferred.")
        unavailable = sum("Unavailable, non-local, linked, or non-regular file" in row["limitations"]
                          for row in self.inventory.values())
        if unavailable:
            self.error(f"{unavailable} executable candidates were unavailable or skipped.")

        # Keep encoded PowerShell commands below Windows' command-line limit.
        batch, characters = [], 0
        for item in paths:
            length = len(json.dumps(str(item[0]))) + 2
            if batch and characters + length > 4000:
                self.inspect_batch(batch)
                batch, characters = [], 0
            if length > 4000:
                self.inspect_batch([item], signatures=False)
            else:
                batch.append(item)
                characters += length
        if batch:
            self.inspect_batch(batch)

    def inspect_batch(self, batch, *, signatures=True):
        rows = self.query(SIGNATURES, [str(path) for path, _, _ in batch]) if signatures else []
        by_path = {ntpath.normcase(row["Path"]):row for row in rows if isinstance(row.get("Path"), str)}
        missing_hash = unavailable = 0
        for path, source, size in batch:
            evidence = {"size":size,"observed via":source}
            try:
                hash_limit = self.args.max_hash_mb * 1024 * 1024
                if size > hash_limit:
                    raise ValueError("file exceeds hash limit")
                evidence["sha256"] = hash_file(path, hash_limit)
            except (OSError, ValueError):
                missing_hash += 1
                self.record_path(path, limitation="SHA-256 unavailable or file exceeds the hash limit")
            row = by_path.get(ntpath.normcase(str(path)), {})
            status = row.get("Status") or "Unavailable"
            evidence["Authenticode"] = status
            if row.get("Publisher"):
                evidence["publisher"] = row["Publisher"]
            signals = {}
            if status == "HashMismatch":
                signals["Authenticode signature hash mismatch"] = 65
            elif status == "NotTrusted":
                signals["Authenticode signer not trusted"] = 35
            elif status == "NotSigned":
                signals["unsigned executable or script"] = 12
            elif status != "Valid":
                self.record_path(path, limitation="Authenticode verification unavailable or unsupported")
                unavailable += 1
            if self.unusual_location(str(path)):
                signals["unexpected executable location"] = 15
            self.scanned_files += 1
            self.record_path(path, check="Executable inspection")
            self.add("Executable integrity", "Windows executable inspected", str(path), path=path,
                     identity=path_identity(path), signals=signals, evidence=evidence,
                     action="Verify the file's source and publisher before running unfamiliar software.")
            sha = evidence.get("sha256")
            if sha and sha in self.ioc["sha256"]:
                self.add("Threat intelligence", "Local SHA-256 indicator match", str(path), path=path,
                         identity=path_identity(path), stable=sha, signals={"local hash IOC match":85},
                         confidence="High", evidence={"sha256":sha},
                         action="Validate the indicator's source before taking action.")
        if missing_hash:
            self.error(f"{missing_hash} candidate hashes unavailable or over the hash limit in this batch.")
        if unavailable:
            self.error(f"{unavailable} Authenticode checks unavailable or unsupported in this batch.")

    def collect(self):
        if self.args.ioc:
            self.check("Local indicators", self.load_indicators)
        if self.targets:
            self.check("Targeted inventory", self.discover_files)
            self.coverage.append({"check":"Whole-system checks","status":"Not configured","detail":"Targeted mode examines the selected local paths."})
        else:
            for label, collector in (
                ("Running processes", self.process_inventory), ("Windows services", self.service_inventory),
                ("Scheduled tasks", self.task_inventory), ("Registry startup entries", self.registry_items),
                ("Startup folders", self.startup_folders), ("TCP connections", self.network_inventory),
                ("Browser extension manifests", self.browser_extensions),
                ("Defender protection status", self.defender_status), ("Defender detections", self.defender_detections),
                ("Windows Firewall", self.firewall),
            ):
                self.check(label, collector)
            if self.args.deep:
                self.check("Deep executable discovery", self.discover_files)
        self.check("Prioritized executable inspection", self.inspect_candidates)
        self.coverage.append({"check":"Spyware and privacy coverage","status":"Not configured",
                              "detail":"This snapshot does not inspect app privacy logs, camera or microphone grants, extension activity, or live network payloads."})
        return self.snapshot()

    def snapshot(self, demo=False):
        self.current = "Baseline"
        index, changes = self.baseline()
        groups = self.correlate()
        return {
            "schema":SCHEMA, "version":VERSION, "started":self.start, "finished":now(), "demo":demo,
            "scope":{"platform":"Windows","home":str(self.home),"windows_version":platform.version() if sys.platform=="win32" else "Synthetic",
                     "deep":self.args.deep,"targets":self.targets,"deferred_files":self.deferred_files,
                     "max_files":self.args.max_files,"max_entries":self.args.max_entries,"hash_limit_mb":self.args.max_hash_mb,
                     "baseline":bool(self.args.baseline)},
            "findings":sorted(self.findings.values(),key=lambda f:(-f["entity_score"],-f["score"],f["subject"])),
            "groups":groups,"inventory":self.inventory_rows(),"coverage":self.coverage,
            "baseline_index":index,"changes":changes,"inspected_files":self.scanned_files,
        }


def demo(args):
    audit = WindowsAudit(args)
    audit.home = Path("Example Windows profile")
    audit.add("Threat intelligence", "Microsoft Defender detection", "Fictional threat",
              signals={"Defender detection currently active":90},
              evidence={"note":"Synthetic example"})
    audit.add("Persistence", "Scheduled task", "Example startup task", signals={"persistence in unusual location":35})
    audit.add("Network", "TCP listener", "Example service", signals={"wildcard listener":10})
    audit.coverage.append({"check":"Synthetic Windows snapshot","status":"Completed","detail":"No live Windows data collected."})
    return audit.snapshot(demo=True)


def self_test(args):
    assert local_path(r"C:\Example\tool.exe") == r"C:\Example\tool.exe"
    assert all(local_path(value) is None for value in (r"\\server\app.exe",r"C:tool.exe",r"C:\tool.exe:stream",r"\\?\C:\tool.exe",r"C:\*.exe"))
    assert command_executable(r'"C:\Program Files\Example\app.exe" --secret abc', r"C:\Windows") == r"C:\Program Files\Example\app.exe"
    assert command_executable(r"\SystemRoot\System32\driver.sys", r"C:\Windows") == r"C:\Windows\System32\driver.sys"
    assert command_executable(r'\\server\a.exe', r"C:\Windows") is None
    windows = WindowsAudit(args)
    fixtures = {
        PROCESSES:[{"ProcessId":42,"Name":"example.exe","ExecutablePath":r"C:\Users\Example\Downloads\example.exe"}],
        ACTIVE_THREATS:[{"ThreatID":12,"ThreatName":"Fixture threat","IsActive":True}],
        DEFENDER_HISTORY:[{"ThreatID":12,"DetectionID":"demo"}],
        CONNECTIONS:[{"OwningProcess":42,"State":"Listen","LocalAddress":"0.0.0.0","LocalPort":1234}],
    }
    windows.query = lambda query, data=None: fixtures.get(query, [])
    windows.process_inventory()
    windows.defender_detections()
    windows.network_inventory()
    data = windows.snapshot()
    assert any(f["severity"]=="Critical" and f["tags"]==["Malware indicator"] for f in data["findings"])
    assert any(f["entity"]==path_identity(r"C:\Users\Example\Downloads\example.exe") for f in data["findings"])
    assert data["scope"]["platform"]=="Windows" and data["inventory"]
    assert "Windows Security Audit" in report_html(data)
    with tempfile.TemporaryDirectory() as temp:
        windows.home = Path(temp).resolve()
        manifest = windows.home/"AppData/Local/Google/Chrome/User Data/Default/Extensions/fixture/1.0/manifest.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text(json.dumps({"name":"Example extension","permissions":["debugger"]}), encoding="utf-8")
        windows.browser_extensions()
        assert any(f["category"]=="Browser extensions" and f["severity"]=="Low" for f in windows.findings.values())
        file = windows.home/"sample.exe"
        file.write_bytes(b"fictional")
        windows.query = lambda query, data=None: [{"Path":str(file),"Status":"HashMismatch"}]
        windows.inspect_batch([(file, "synthetic fixture", file.stat().st_size)])
        assert windows.scanned_files==1 and any(f["severity"]=="High" for f in windows.findings.values())
    print("Windows self-test passed: path handling, collector fixtures, Defender tags, Authenticode scoring, extension manifests and HTML.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", "-o", type=Path, help="HTML report path")
    parser.add_argument("--json", dest="json_path", type=Path, help="Optional JSON snapshot path")
    parser.add_argument("--baseline", type=Path, help="Previous full Windows JSON snapshot")
    parser.add_argument("--ioc", type=Path, help="Optional local JSON file with sha256 and ips arrays")
    parser.add_argument("--target", action="append", type=Path, default=[], help="Inspect a local executable or directory; repeatable")
    parser.add_argument("--deep", action="store_true", help="Also look in Downloads and the current user's local Temp folder")
    parser.add_argument("--max-files", type=int, default=1200, help="Maximum executable inspections (default: 1200)")
    parser.add_argument("--max-entries", type=int, default=12000, help="Maximum files encountered per directory walk (default: 12000)")
    parser.add_argument("--max-hash-mb", type=int, default=128, help="Maximum MiB read per SHA-256 hash (default: 128)")
    parser.add_argument("--timeout", type=int, default=45, help="Windows PowerShell query timeout in seconds (default: 45)")
    parser.add_argument("--demo", action="store_true", help="Generate a fictional report on any platform")
    parser.add_argument("--self-test", action="store_true", help="Run synthetic validation without collecting Windows data")
    args = parser.parse_args()
    args.home = None
    if min(args.max_files,args.max_entries,args.max_hash_mb,args.timeout) < 1:
        parser.error("File caps, size limits and timeout must be positive.")
    if args.target and (args.deep or args.demo or args.self_test):
        parser.error("--target runs targeted collection. Use --deep, --demo and --self-test separately.")
    if args.self_test:
        self_test(args)
        return
    if sys.platform != "win32" and not args.demo:
        parser.error("Live Windows collection requires Windows. Use --demo or --self-test on other platforms.")
    targets = {}
    for target in args.target:
        path = Path(os.path.abspath(target.expanduser()))
        try:
            info = local_stat(path)
        except OSError as exc:
            parser.error(f"Cannot inspect target {path}: {exc}")
        if not stat.S_ISDIR(info.st_mode) and not (stat.S_ISREG(info.st_mode) and path.suffix.lower() in EXECUTABLES):
            parser.error("A target must be a local directory or supported executable or script.")
        targets[ntpath.normcase(str(path))] = path
    args.target = sorted(targets.values())
    profile = Path(os.environ.get("LOCALAPPDATA") or (Path.home()/"AppData/Local")) if sys.platform=="win32" else Path.cwd()
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    output = (args.output or profile/"SecurityAudit"/f"windows_security_report_{stamp}.html").expanduser().resolve()
    destinations = [output]
    if args.json_path:
        destinations.append(args.json_path.expanduser().resolve())
    inputs = {p.expanduser().resolve() for p in (args.baseline,args.ioc) if p}
    if (len(set(destinations)) != len(destinations) or inputs.intersection(destinations) or
            any(out==target or out.is_relative_to(target) for out in destinations for target in args.target)):
        parser.error("Use distinct report, input and snapshot paths. Save reports outside scanned targets.")
    data = demo(args) if args.demo else WindowsAudit(args).collect()
    private_write(output, report_html(data))
    if args.json_path:
        private_write(destinations[1], json.dumps(data, ensure_ascii=True, indent=2))
    print("HTML report:", output)
    print("Findings:", len(data["findings"]), "| Files inspected:", data["inspected_files"])
    print("Coverage limitations:", sum(row["status"]!="Completed" for row in data["coverage"]))


if __name__ == "__main__":
    main()
