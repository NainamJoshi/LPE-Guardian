# LPE Guardian

LPE Guardian is a read-only Linux security auditing toolkit for detecting and documenting configuration conditions that may contribute to local privilege escalation. It inventories system state, analyzes permissions and service configuration, and produces TXT or PDF reports. It does not attempt exploitation or change system configuration.

## Objectives and features

- Collect host, kernel, distribution, account, UID/GID and group information.
- Discover SUID/SGID files and compare binary names with a local GTFOBins reference list.
- Review sensitive file permissions, ownership and parent-directory write access.
- Inspect systemd units and resources referenced by root services.
- Review current-user sudo permissions without prompting for credentials, plus sudoers file ownership and modes.
- Inspect system cron configuration and accessible user crontabs for writable root-job resources.
- Compare installed Debian kernel package versions with distribution-specific CVE data when verified records are present.
- Classify findings centrally, preserve evidence and record module completion status.
- Generate detailed text and ReportLab PDF reports under `reports/`.

## Technology

- Python 3.10 or later; developed and checked with Python 3.13.5.
- Python standard library for host inspection, filesystem traversal, JSON, CLI handling, logging and subprocess execution.
- ReportLab for PDF output. No other third-party package is required directly.

## Project structure

```text
LPE-Guardian/
├── main.py
├── modules/
│   ├── system_info.py
│   ├── suid_sgid.py
│   ├── file_permissions.py
│   ├── service_audit.py
│   ├── sudo_audit.py
│   ├── cron_audit.py
│   └── kernel_audit.py
├── core/
│   ├── scanner.py
│   └── risk_analyzer.py
├── database/
│   ├── gtfobins.json
│   └── cve_database.json
├── reportmod/
│   ├── txt_report.py
│   └── pdf_report.py
├── utils/
│   ├── command_runner.py
│   └── logger.py
├── reports/                 # Generated TXT/PDF reports
├── README.md
└── requirements.txt
```

`reportmod/` contains report-generation code. `reports/` contains generated reports. Application logs are stored separately under `$XDG_STATE_HOME/lpe-guardian/application.log`, or `~/.local/state/lpe-guardian/application.log` when `XDG_STATE_HOME` is unset. If the state directory cannot be written, logging falls back to stderr.

## Installation

On Debian-based distributions, create and activate a virtual environment, then install the one declared dependency:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows, the application cannot run Linux-specific audits. The virtual environment can be activated with `.venv\\Scripts\\Activate.ps1`, but run LPE Guardian inside a Debian-based Linux host or VM such as Parrot, Kali or Ubuntu.

## Usage

Run the interactive terminal menu:

```bash
python3 main.py
```

Command-line modes:

```bash
python3 main.py --standard
python3 main.py --full
python3 main.py --system-info
python3 main.py --report txt
python3 main.py --report pdf
python3 main.py --version
```

`--standard` runs with the current account's access. `--full` runs the same read-only checks with whatever access the current process already has; start it as an administrator yourself to expose additional protected configuration. LPE Guardian never invokes `sudo` to elevate and never asks for a password. A report option runs a standard scan and writes a timestamped report. If a generated filename already exists, a numeric suffix is added instead of overwriting it.

Reports are saved as `reports/LPE_Guardian_Report_YYYYMMDD_HHMMSS.txt` or `.pdf`. TXT output needs no external library. PDF output requires ReportLab from `requirements.txt`.

## Modules

Each scan module returns structured findings, a completion status and a summary. The scanner isolates module errors and continues with later checks.

| Module | Scope |
| --- | --- |
| `system_info` | Account, groups, OS release, kernel, architecture and hostname |
| `suid_sgid` | SUID/SGID regular files; excludes pseudo-filesystems, does not follow symlinks, and skips filesystem boundaries during the default full-tree walk |
| `file_permissions` | Sensitive system paths, home directories, service and cron configuration, and privileged binary paths |
| `service_audit` | Available systemd units, root execution identity, executable/configuration references and writable PATH directories |
| `sudo_audit` | `sudo -n -l` (non-interactive) and sudoers ownership/modes/includes |
| `cron_audit` | System cron files, periodic script directories, accessible spool files and the current user's `crontab -l` |
| `kernel_audit` | Running kernel, installed Debian kernel packages and matching against bundled advisory version ranges |

Status values distinguish `completed`, `partially_completed`, `permission_denied`, `not_available` and module errors. A scan can still produce a report when individual checks are unavailable.

## Risk classification

The central analyzer assigns `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `INFO` using explicit finding categories and evidence. For example, broadly writable sudo policy or a writable root cron configuration is critical; a writable resource referenced by a root service is high pending verification; a GTFOBins name match is high with low confidence because the match alone does not prove exploitability; and an ordinary SUID/SGID inventory item is lower severity. Sudo NOPASSWD rules are rated by their authorized command, not by the tag alone. Every finding includes evidence, a risk explanation, confidence, verification status and remediation guidance. Duplicate module/category/resource findings are collapsed.

There is no overall numeric security score. Severity is a triage aid, not a claim that an attack path was successfully demonstrated.

## Reference data and limitations

`database/gtfobins.json` contains binary names, broad capability categories and upstream reference links. It intentionally contains no command sequences. A binary-name match is only a prompt for investigation.

`database/cve_database.json` contains the schema and official-source policy but currently has no CVE records. LPE Guardian does not invent affected-version ranges and does not infer security from `uname` alone. Until verified distribution-specific records are added, kernel assessment reports that status requires verification against sources such as the Debian Security Tracker or Ubuntu Security Notices. Even with records, vendor advisories and package state should be checked before remediation decisions.

Filesystem permissions do not fully model ACLs, mount options, systemd sandboxing, runtime state or every command expansion. A permission observation is not proof that a process uses a resource in a vulnerable way. Filesystem scans can take time and report partial results when paths are inaccessible. The default SUID/SGID walk skips other filesystem devices and `/proc`, `/sys`, `/dev` and `/run`; a separately mounted home or data filesystem is therefore outside that walk.

## Safety

The toolkit is designed for read-only auditing. Subprocesses use argument lists without a shell, have timeouts, and never execute commands extracted from service or cron files. The only user-privilege query is `sudo -n -l`; it cannot request a password. The application does not change permissions, ownership, sudoers, services, cron jobs or kernel settings, and it does not execute exploit techniques.

## Verification and testing

Basic environment and CLI checks:

```bash
.venv/bin/python -m py_compile main.py core/*.py modules/*.py reportmod/*.py utils/*.py
.venv/bin/python main.py --help
.venv/bin/python main.py --system-info
.venv/bin/python main.py --standard
.venv/bin/python main.py --report txt
.venv/bin/python main.py --report pdf
```

For safe permission checks, create fixture files only in a temporary directory owned by the test user. Exercise `scan_suid_sgid([temp_dir])`, `audit_file_permissions([temp_dir])`, `audit_services([temp_unit_dir])`, and `audit_cron([temp_cron_file], include_user_crontab=False)` against fixture files; create temporary SUID/SGID mode bits only on those fixture files. Pass a temporary sudoers fixture to `audit_sudoers([temp_file])` to verify metadata detection. Use `tempfile.TemporaryDirectory()` so fixtures are removed automatically. Never place test fixtures under real `/etc`, `/usr`, `/var/spool` or systemd directories. No escalation payloads are needed or appropriate.

Kernel information and reports can be checked on any Linux host. Kernel CVE results cannot be considered comprehensive until verified distribution-specific records are maintained. Run a scan as an ordinary account to observe permission-limited statuses; a full audit requires launching the program with suitable privileges manually.

## Future improvements

- Add a process for refreshing distribution-specific CVE records from official advisory feeds, with verification dates and review before publication.
- Expand read-only checks for file capabilities, mount options, ACLs and systemd hardening directives.
- Add fixture-driven automated regression tests that run entirely in temporary directories.
- Improve vendor package and advisory matching for non-Debian distributions.
