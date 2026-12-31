# Security Audit

Read-only Python scanners for macOS and Windows. Both produce the same interactive HTML report, with a searchable inventory, severity filters, correlated findings, baseline changes, and coverage limitations. Use Python 3.9 or newer.

| Platform | Entry point |
| --- | --- |
| macOS | [`mac_security_audit_v4.py`](mac_security_audit_v4.py) |
| Windows 10 or 11 | [`windows_security_audit_v1.py`](windows_security_audit_v1.py) with built-in Windows PowerShell 5.1 |

## Windows quick start

Clone or download this repository. Keep both Python files in the same folder because the Windows entry point imports the shared report and evidence model from the macOS file. From PowerShell in that folder:

```powershell
py -3 windows_security_audit_v1.py --self-test
$report = "$env:LOCALAPPDATA\SecurityAudit\security_report.html"
$baseline = "$env:LOCALAPPDATA\SecurityAudit\security_baseline.json"
py -3 windows_security_audit_v1.py --output $report --json $baseline
Invoke-Item $report
```

The Windows version reads process, service, scheduled-task, startup, TCP, Defender, firewall, and Chromium extension inventory. It hashes executable candidates and checks Authenticode signatures. Start with your normal user account and check **Coverage & limitations** for restricted collectors. The scanner does not elevate itself or start a Defender scan.

Use `--deep` to add executable discovery in Downloads and the current user's local temporary folder. Use `--target PATH` for a local executable or folder, or `--demo` for a fictional report. `--help` lists the Windows options. Windows does not currently include the macOS-specific app privacy log collectors. Keep HTML and JSON reports in an access-restricted folder.

## macOS quick start

```sh
git clone https://github.com/crmoraes/security_audit.git
cd security_audit
python3 mac_security_audit_v4.py --self-test

mkdir -p ./mac-audit-reports
python3 mac_security_audit_v4.py \
  --output ./mac-audit-reports/security_report.html \
  --json ./mac-audit-reports/security_baseline.json
open ./mac-audit-reports/security_report.html
```

Start with your normal user account. The JSON snapshot is optional. Keep any reports private because they can contain local paths, account information, and security settings.

To preview the interface with fictional data, run `python3 mac_security_audit_v4.py --demo --output demo.html` and open `demo.html`.

## Read the report

- **Scan inventory** lists recorded files, folders, and observations. Search by path or filter by item type, classification, or risk. Expand **Details** to see checks, evidence, and limitations.
- **Findings** shows individual observations and their scores. **Correlated entities** groups related evidence, such as a file signature check and a running process.
- **Coverage & limitations** shows which checks were blocked, skipped, or limited by scan settings. A malware indicator warrants verification, and a spyware-related permission can be used by legitimate software. “No indicators found” applies to the checks performed.

## macOS scan options

The examples below use the macOS entry point.

### Include registered login and background items

The default and deep scans skip Apple's `sfltool dumpbtm`. The report lists **Background items (sfltool)** as **Not configured** under **Coverage & limitations**. The other persistence checks still run.

Add `--background-items` to a whole-Mac scan to include the registry. macOS may ask for administrator approval. You can cancel the prompt and continue with the rest of the scan.

```sh
python3 mac_security_audit_v4.py --background-items \
  --output ./mac-audit-reports/background_items.html
```

### Recheck specific apps

Repeat `--target` to verify selected app bundles and inspect their executables. The main executables are inspected before nested code.

```sh
python3 mac_security_audit_v4.py \
  --target "/Applications/WhatsApp.app" \
  --target "/Applications/Google Chrome.app" \
  --output ./mac-audit-reports/targeted_apps.html
open ./mac-audit-reports/targeted_apps.html
```

Run a whole-Mac scan for process, network, privacy-permission, and browser-extension checks.

### Check Claude Desktop privacy references

A normal or deep scan checks detected Claude Desktop bundles. To scan Claude Desktop on its own:

```sh
python3 mac_security_audit_v4.py --target "/Applications/Claude.app" \
  --output ./mac-audit-reports/claude_privacy.html
open ./mac-audit-reports/claude_privacy.html
```

The scanner checks up to 256 MiB per archive in `app.asar` and `ion-dist.asar` for known Sift, Glistening Summit, and Umber Finch references. Matches appear as informational **Privacy findings** with the matching markers and Claude version. Check **Coverage & limitations** for missing, unreadable, or size-limited archives.

Whole-Mac scans and targeted Claude Desktop scans also check for the three known Umber Finch state filenames in the selected user’s `Library/Application Support/Claude` folder. They report the filename and file type without opening those files. A bundle reference or state filename alone cannot establish that code ran or sent data. [Anthropic’s explanation of the test](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude)

### Review Claude Desktop logs

Use `--claude-logs` to add a local log review. Without the flag, the check is skipped and noted under **Coverage & limitations**.

```sh
python3 mac_security_audit_v4.py --target "/Applications/Claude.app" --claude-logs \
  --output ./mac-audit-reports/claude_log_review.html
open ./mac-audit-reports/claude_log_review.html
```

The scanner reviews recognized Desktop, web-view, Filesystem connector, and Control Chrome logs. **Privacy findings** reports fixed labels and counts for recognized execution, submission, script-block, privacy-setting, and local file access events. It does not include log excerpts, private paths from log records, IDs, or payloads. A logged submission does not verify its contents or consent, and a Filesystem reply does not establish an upload. Coverage depends on retained logs and recognized formats.

### Review Claude Code, ChatGPT, Codex, and WhatsApp logs

Use `--privacy-logs APP` once per app. Each review is off by default.

```sh
python3 mac_security_audit_v4.py \
  --privacy-logs claude-code --privacy-logs chatgpt \
  --privacy-logs codex --privacy-logs whatsapp \
  --output ./mac-audit-reports/app_privacy_logs.html
open ./mac-audit-reports/app_privacy_logs.html
```

This checks recognized Claude Code debug and daemon logs, ChatGPT Classic diagnostics, modern shared ChatGPT/Codex desktop logs, Codex CLI and TUI logs, and readable WhatsApp plaintext diagnostics in standard macOS locations. Selecting both OpenAI options reviews the shared desktop source once and labels it as shared.

The report uses fixed event labels and counts. Log text, account IDs, file paths from log records, and payloads stay out of the report. Missing, inaccessible, or capped sources appear under **Coverage & limitations**. The review does not open conversation stores, transcripts, credential files, or browser databases.

The default privacy log file cap is **32 per opted-in source**. Increase it with `--privacy-log-max-files N`, for example to review up to 200 files from the shared ChatGPT/Codex desktop source:

```sh
python3 mac_security_audit_v4.py \
  --target "/Applications/ChatGPT.app" --privacy-logs chatgpt \
  --privacy-log-max-files 200 --output ./mac-audit-reports/desktop_privacy_logs.html
```

The flag changes only the file count. Log review still requires opt-in, and separate limits of 32 MiB per file and 128 MiB per source still apply. Check **Coverage & limitations** for the number of recognized files read.

### Run a deeper scan

```sh
python3 mac_security_audit_v4.py --deep \
  --max-files 13000 --max-entries 50000 \
  --max-hash-mb 256 --history-hours 72 --timeout 60 \
  --output ./mac-audit-reports/security_report_deep.html \
  --json ./mac-audit-reports/security_deep.json
```

The scanner prioritizes running and persistent code, browser native messaging hosts, permission-linked executables, and app entry points before bulk nested code. `--max-files` caps individual executable inspections and defaults to 1,200 when omitted. `--max-entries` caps files visited per directory walk. The report shows candidates deferred at the inspection cap.

Use `--baseline PATH` with a full JSON snapshot from the same user and target scope to review changes. This is a point-in-time audit, and access restrictions can limit what it sees. A report cannot establish that a Mac is free of malware.

## Guide and license

Open [How_To_Guide.html](How_To_Guide.html) in a local browser for the full guide, including scan recipes, optional local indicators and YARA rules, opt-in hash reputation, and troubleshooting. Run `python3 mac_security_audit_v4.py --help` for the command reference.

[Apache License 2.0](LICENSE)
