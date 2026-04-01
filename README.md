# Generate-CKLB.ps1

Generates a STIG Viewer 3 `.cklb` checklist file for the **VMware Cloud Foundation vSphere ESX 9.x SRG V1R1** benchmark by dynamically loading rule definitions from a local `Rules\` directory and serializing the result to JSON.

---

## Overview

This script automates the creation of a blank-but-structured `.cklb` file populated with all rules defined for the ESX 9.x SRG. The output is ready to be opened in STIG Viewer 3 or consumed by downstream checklist aggregation/comparison tooling.

Each rule is sourced from an individual `.ps1` file in the `Rules\` subdirectory (dot-sourced at runtime), allowing the rule set to be maintained and extended independently of the generator script.

---

## Prerequisites

| Requirement | Detail |
|---|---|
| PowerShell | 5.1 or 7+ |
| Rules directory | `$PSScriptRoot\Rules\` must exist and contain at least one rule `.ps1` file |
| Write access | The output path must be writable |

No external modules or elevated privileges are required.

---

## Directory Structure

```
Generate-CKLB.ps1
└── Rules\
    ├── template.ps1      ← excluded from loading (reserved)
    ├── V-XXXXXX.ps1
    ├── V-XXXXXX.ps1
    └── ...
```

Each file in `Rules\` (except `template.ps1`) is dot-sourced and expected to return a rule object with at minimum a `Severity` property (`high`, `medium`, or `low`) conforming to the CKLB schema.

---

## Parameters

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `-OutputPath` | `string` | No | Current working directory | Directory where the `.cklb` file will be written |

---

## Usage

### Basic — write to current directory
```powershell
.\Generate-CKLB.ps1
```

### Specify output directory
```powershell
.\Generate-CKLB.ps1 -OutputPath "C:\STIGs\Output"
```

### Capture verbose output
```powershell
.\Generate-CKLB.ps1 -OutputPath "C:\STIGs\Output" -Verbose
```

---

## Output

| Item | Detail |
|---|---|
| **File name** | `VMware_vSphere_ESX_9x_SRG_V1R1.cklb` |
| **Format** | JSON (UTF-8, depth 20) |
| **STIG ID** | `VMware_VCF_vSphere_ESX_9x_SRG_V1R1` |
| **Benchmark** | VMware Cloud Foundation vSphere ESX 9.x SRG V1R1 |
| **Release** | Release 1 — 17 Jun 2025 |

On success, the console prints a summary:

```
SUCCESS: CKLB written to C:\STIGs\Output\VMware_vSphere_ESX_9x_SRG_V1R1.cklb
  Rules generated  : 142
  CAT I  (high)    : 12
  CAT II (medium)  : 98
  CAT III (low)    : 32
```

---

## CKLB Schema

The generated file follows the STIG Viewer 3 checklist format:

```
cklb
├── title
├── id                  (random GUID per run)
├── active
├── mode
├── has_path
├── cklb_version
├── target_data
│   ├── target_type
│   ├── host_name       (blank — populate post-generation)
│   ├── ip_address      (blank)
│   ├── mac_address     (blank)
│   ├── fqdn            (blank)
│   └── role
└── stigs[]
    ├── stig_name
    ├── stig_id
    ├── uuid            (random GUID per run)
    ├── release_info
    ├── version
    └── rules[]         (loaded from Rules\)
```

> **Note:** `target_data` fields (host name, IP, MAC, FQDN) are intentionally left blank. These should be populated in STIG Viewer 3 after loading the checklist, or patched programmatically by an aggregation wrapper.

---

## Adding Rules

1. Copy `Rules\template.ps1` to a new file named after the STIG rule ID (e.g., `V-999999.ps1`).
2. Populate the required rule properties per the template structure.
3. Re-run `Generate-CKLB.ps1` — the new rule will be automatically included.

`template.ps1` is explicitly excluded from loading and will never appear in generated output.

---

## Notes

- Each run generates fresh GUIDs for both the STIG UUID and the CKLB ID. This is expected behavior; downstream tooling should key on `stig_id` rather than the UUID when tracking checklists across runs.
- The output file is overwritten on each run (`-Force`). Back up or version-control generated `.cklb` files if change history is needed.
- This script pairs naturally with CKLB aggregation and comparison tools targeting the same ESX 9.x SRG benchmark.
