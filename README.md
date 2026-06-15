# printer-snmp-profiler

`printer-snmp-profiler` is a standalone Python 3.11+ GUI tool for profiling printer SNMP data. It scans targeted, safe OID roots, decodes common monitoring data, and exports JSON artifacts that a coding agent can use to improve FleetLink vendor profiles.

It does not connect to FleetLink, send data to a server, scan IP ranges, or brute force SNMP communities.

## Install

Use Python 3.11+ built with Tkinter support. On macOS/Homebrew, `python3.12` commonly includes Tkinter; some embedded Python distributions do not.

```bash
cd printer-snmp-profiler
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

On Windows:

```powershell
cd printer-snmp-profiler
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```

## GUI Usage

1. Enter the printer IP address.
2. Keep port `161` unless the printer or lab simulator uses another SNMP port.
3. Select vendor:
   - `auto` detects the enterprise root from `sysObjectID`.
   - `ricoh` scans `1.3.6.1.4.1.367`.
   - `toshiba` scans `1.3.6.1.4.1.1129`.
   - `other` only scans standard OIDs unless `sysObjectID` provides an enterprise root.
4. Select SNMP version.
5. For SNMP v1/v2c, enter the community string. The default is `public`.
6. For SNMP v3, enter username, security level, auth protocol/password, and privacy protocol/password as required by the printer.
7. Set timeout, retries, max OIDs per root, and output folder.
8. Click:
   - `Test Connection` to read `sysDescr` and `sysObjectID`.
   - `Scan Identity` for identity GETs only.
   - `Scan Standard OIDs` for System-MIB, Host Resources MIB, Printer-MIB, interfaces, and IP info.
   - `Scan Vendor OIDs` for the detected or selected enterprise tree.
   - `Full Scan` for identity, standard, then vendor scans.
   - `Stop/Cancel` to stop after the current SNMP operation; a partial report is still written.

## SNMP v1/v2c Scan

Use SNMP v2c unless the printer only supports v1.

```text
SNMP version: v2c
Community: public
Timeout: 3
Retries: 1
```

If the request times out, check printer reachability, firewall rules, SNMP enablement, the community string, and whether the device expects v1 instead of v2c.

## SNMP v3 Scan

Fill only the fields required by the selected security level:

```text
noAuthNoPriv: username only
authNoPriv: username + auth protocol + auth password
authPriv: username + auth protocol/password + privacy protocol/password
```

The tool never writes SNMPv3 auth or privacy passwords to reports or logs. Reports include only SNMP version, security level, auth protocol, and privacy protocol.

## Safe Scan Scope

The tool does not walk `.1` or all of `1.3.6.1.4.1` by default. It only scans targeted roots:

```text
Identity GET:
1.3.6.1.2.1.1.1.0
1.3.6.1.2.1.1.2.0
1.3.6.1.2.1.1.3.0
1.3.6.1.2.1.1.5.0

Standard WALK:
1.3.6.1.2.1.1
1.3.6.1.2.1.25
1.3.6.1.2.1.43
1.3.6.1.2.1.2
1.3.6.1.2.1.4

Vendor WALK:
Ricoh:   1.3.6.1.4.1.367
Toshiba: 1.3.6.1.4.1.1129
Auto:    enterprise root derived from sysObjectID
```

Each walk stops when the returned OID leaves the requested root or when `Max OIDs per root` is reached.

## Output Files

Each scan creates:

```text
snmp-captures/
  <vendor>_<model-or-unknown>_<serial-or-unknown>_<snmp-version>_<timestamp>/
    scan-report.json
    raw-identity.json
    raw-standard-walk.json
    raw-vendor-walk.json
    decoded-metrics.json
    candidate-profile.json
    summary.txt
```

File meaning:

- `scan-report.json`: complete report with device identity, raw walks, decoded metrics, candidate profile, counts, timing, and errors.
- `raw-identity.json`: identity GET results.
- `raw-standard-walk.json`: standard MIB walk results.
- `raw-vendor-walk.json`: vendor enterprise walk results.
- `decoded-metrics.json`: normalized decoded metric candidates.
- `candidate-profile.json`: the main handoff artifact for a coding agent. Low-confidence vendor-private OIDs are marked as candidates and must not be treated as confirmed.
- `summary.txt`: short human-readable scan summary.

Community strings are masked as `***`. SNMPv3 passwords are not saved.

## FleetLink Handoff

Send these files to the coding agent when improving FleetLink vendor profiles:

```text
scan-report.json
candidate-profile.json
```

Tell the agent the printer vendor/model, whether the scan used real hardware or a simulator, and which metrics were manually verified on the printer UI.

## Build Windows .exe With PyInstaller

Building an executable is optional for v1.0.0.

```bash
pip install pyinstaller
pyinstaller --onefile --windowed --name printer-snmp-profiler main.py
```

The executable will be under `dist/`.

## Security and Authorization

Only scan printers you own or are authorized to manage. Do not scan networks, IP ranges, or third-party devices. This tool does not brute force communities and only scans the single IP address entered by the user.
