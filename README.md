# windows-forensics-triage

[![CI](https://github.com/Maazi11/windows-forensics-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/Maazi11/windows-forensics-triage/actions/workflows/ci.yml)

First-response triage for a Windows host: take the CSV output of three of Eric Zimmerman's forensic tools,
merge it into one super-timeline and flag the execution, persistence and anti-forensics activity an analyst
should look at first, mapped to MITRE ATT&CK.

| Tool | Artifact | What it answers |
|---|---|---|
| PECmd | Prefetch (`C:\Windows\Prefetch\*.pf`) | Which programs ran, how often, when, and which files they touched |
| AmcacheParser | `Amcache.hve` | Which executables existed on disk, their SHA1, version info and compile time |
| EvtxECmd | Security / System event logs | Process creation (4688), account changes (4720/4732), log clearing (1102/104) |

![Findings](screenshots/findings.png)

## The scenario

Host **WS-FIN-07** (finance workstation, user `CORP\a.weber`) in the same fictional incident as my
[phishing-email-analyzer](https://github.com/Maazi11/phishing-email-analyzer) and
[kql-threat-hunting](https://github.com/Maazi11/kql-threat-hunting) projects. Reading the 11 findings in time order
reconstructs the attack chain:

| Time (UTC) | Finding | ATT&CK |
|---|---|---|
| 09:14:06 | WINWORD.EXE starts `powershell -nop -w hidden -enc …` | T1566.001, T1059.001 |
| 09:16:06 | certutil downloads `tools.zip` to `C:\Users\Public` (first run ever) | T1105, T1140 |
| 09:18:07 | `u.exe` in `C:\Users\Public`: no version info, compile time 1992, run once | T1204.002, T1027 |
| 09:22:06 | rundll32 loads `comsvcs.dll` and writes a dump file: LSASS credential dumping | T1003.001 |
| 09:24–09:25 | `svc_backup2` created and added to local Administrators | T1136.001, T1098 |
| 09:40:06 | vssadmin run for the first time (RunCount 1): possible shadow copy deletion, no command line logged | T1490 |
| 09:41:30 | Security and System logs cleared | T1070.001 |

The benign activity in the same data (Chrome, Teams, OneDrive, Word with RunCount 87, a Zoom installer in
Downloads) is either not flagged or flagged **low**, which is the point: triage should rank, not just match.

The full output is in [docs/sample-findings.md](docs/sample-findings.md).

## Rules

| ID | Rule | Sources | Severity logic |
|---|---|---|---|
| WT-001 | Executable in a user-writable folder (Public, Temp, Downloads, ProgramData) | Amcache + Prefetch | high without product metadata, low with it |
| WT-002 | Living-off-the-land binary (certutil, rundll32, regsvr32, mshta, vssadmin, …) | Prefetch + 4688 | needs a risk signal: comsvcs.dll loaded (critical), user-writable files touched, or RunCount ≤ 2 |
| WT-003 | PE without ProductName/Version, reporting implausible compile times and the SHA1 | Amcache | high |
| WT-004 | Office application spawning a script host | 4688 | high |
| WT-005 | Local account created / added to Administrators | 4720, 4732 | high |
| WT-006 | Security (1102) or System (104) log cleared | EVTX | critical |
| WT-007 | System binary name (svchost.exe, lsass.exe …) outside Windows directories | Amcache | high |

Correlation across artifacts: a LOLBin finding pulls the matching 4688 command line (±2 min), and a
user-writable binary from Amcache is linked to its Prefetch runs. The report ends with **pivots** to sweep other
hosts for: the SHA1, the file path and the (defanged) download URL.

## Usage

```bash
pip install -e ".[dev]"
wintriage data/WS-FIN-07 --out reports
wintriage data/WS-FIN-07 --start "2026-12-03 09:30:00" --out reports   # restrict to a time window
pytest
```

Outputs in `reports/`: `report.html` (self-contained, autoescaped), `findings.md`, `findings.json`, `timeline.csv`.

On a real host the inputs come from the EZ tools, run on a collected triage image:

```powershell
PECmd.exe -d C:\triage\Windows\Prefetch --csv C:\triage\out
AmcacheParser.exe -f C:\triage\Windows\AppCompat\Programs\Amcache.hve --csv C:\triage\out
EvtxECmd.exe -d C:\triage\Windows\System32\winevt\Logs --csv C:\triage\out
wintriage C:\triage\out --host WS-FIN-07
```

The loader detects the tool from the CSV header and needs only a few columns per tool, so extra columns from
newer tool versions are ignored. Timestamps are treated as UTC, the EZ tools default.

![Timeline](screenshots/timeline.png)

## Honest limits

- **The data is synthetic.** `scripts/generate_artifacts.py` writes the three CSVs, modelled on the column layout of
  PECmd, AmcacheParser and EvtxECmd output. No real host was collected and the tools were not run for this
  dataset; a test checks that the committed CSVs are exactly what the generator produces.
- Prefetch keeps the files loaded for the **last** run only, so WT-002 anchors on that run.
- The rules are triage heuristics. They miss what the three artifacts don't record (e.g. fileless activity
  without 4688 auditing, Prefetch disabled on servers) and need tuning per environment.
- No ShimCache, SRUM, LNK/JumpLists or registry Run keys yet; see the roadmap below.

## Roadmap

- Registry persistence (RECmd: Run keys, services) and LNK/JumpLists (LECmd/JLECmd)
- Sysmon EVTX (event 1, 3, 11) as a fourth source
- Run against a real Windows VM from my home lab after attack simulation, replacing the synthetic set

## Project layout

```
src/wintriage/artifacts.py   CSV loaders, tool detection, normalised events
src/wintriage/rules.py       WT-001…WT-007, correlation, pivots
src/wintriage/report.py      HTML / Markdown / JSON / CSV timeline
src/wintriage/cli.py         command line
scripts/generate_artifacts.py synthetic WS-FIN-07 dataset
tests/                       21 tests
```

## Credits

Column layouts follow the output of Eric Zimmerman's tools (PECmd, AmcacheParser, EvtxECmd,
https://ericzimmerman.github.io). Technique IDs from MITRE ATT&CK®.

MIT licence.
