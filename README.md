# Client L3 — WiX v4 MSI Installer

Installs **Client_L3.exe** as a Windows Service using **NSSM** (Non-Sucking Service Manager).  
Supports password-protected removal to prevent unauthorized service tampering.

---

## Project layout

```
WixServiceInstaller/
├── bin/                        ← Put all runtime files here before building
│   ├── Client_L3.exe           ← Your C++ app
│   ├── concrt140.dll
│   ├── vcruntime140.dll
│   ├── vcruntime140_1.dll
│   ├── msvcp140.dll
│   ├── nssm.exe                ← Download separately (see below)
│   └── CustomActions.dll       ← Built by CMake
│
├── src/
│   ├── Variables.wxi           ← ★ Edit this to rebrand / reconfigure
│   ├── Product.wxs             ← Root package definition
│   ├── Components.wxs          ← Files, directories, registry
│   ├── CustomActions.wxs       ← CA declarations
│   └── UI.wxs                  ← Custom installer dialogs
│
├── CustomActions/
│   ├── CustomActions.cpp       ← Password hashing + NSSM orchestration
│   └── CustomActions.def       ← DLL exports
│
└── CMakeLists.txt
```

---

## Prerequisites

| Tool | Version | Notes |
|------|---------|-------|
| Visual Studio 2022 | any edition | C++ Desktop workload |
| WiX Toolset v4 | 4.x | `dotnet tool install --global wix` |
| CMake | ≥ 3.21 | |
| NSSM | 2.24+ | win64 build — see below |

### Download NSSM
1. Go to <https://nssm.cc/download>
2. Download the latest zip (e.g. `nssm-2.24.zip`)
3. Extract `win64\nssm.exe` → place in `bin\nssm.exe`

---

## Step-by-step build

### 1. Configure Variables.wxi
Open `src/Variables.wxi` and update:
- `ProductName`, `Manufacturer`, `ProductVersion`
- `UpgradeCode` — **generate a fresh GUID** (`[guid]::NewGuid()` in PowerShell)
- `ServiceName`, `ServiceDisplayName`, `ServiceDescription`

### 2. Populate the bin\ folder
```
bin\
  Client_L3.exe
  concrt140.dll
  vcruntime140.dll
  vcruntime140_1.dll
  msvcp140.dll
  nssm.exe
```

### 3. Build CustomActions.dll
```powershell
# Open "x64 Native Tools Command Prompt for VS 2022"
cd WixServiceInstaller
cmake -S . -B build -A x64
cmake --build build --config Release
# → bin\CustomActions.dll
```

### 4. Build the MSI
```powershell
cd src

wix build `
  Product.wxs `
  Components.wxs `
  CustomActions.wxs `
  UI.wxs `
  -arch x64 `
  -d CustomActionsDll="..\bin\CustomActions.dll" `
  -ext WixToolset.UI.wixext `
  -o ..\ClientL3Setup.msi
```

Output: `WixServiceInstaller\ClientL3Setup.msi`

---

## Installer behaviour

### On Install
1. Copies `Client_L3.exe` + all DLLs to `%ProgramFiles%\MyCompany\Client L3\`
2. Copies `nssm.exe` to `…\tools\`
3. Creates `…\logs\` folder for NSSM stdout/stderr rotation
4. Prompts user to set an **optional protection password**
   - Leave blank → no password protection
   - Set a password → SHA-256 hash stored in `HKLM\SOFTWARE\MyCompany\Client L3\ServicePasswordHash`
5. Registers `Client_L3.exe` as an **auto-start Windows Service** via NSSM
6. Starts the service immediately

### On Uninstall
1. If a password was set → **VerifyPasswordDlg** appears
2. Wrong password (or no password) → removal is **blocked** (both in UI and in the execute sequence, so silent `msiexec /x` is also blocked)
3. Correct password → NSSM stops and removes the service, then files are deleted

### Service features (via NSSM)
- Auto-restart on crash (3-second delay)
- stdout/stderr redirected to `…\logs\service_stdout.log` / `service_stderr.log`
- Log rotation at 10 MB
- Start type: `SERVICE_AUTO_START`

---

## Customisation tips

| What | Where |
|------|-------|
| Change service name / display name | `src/Variables.wxi` |
| Add more NSSM parameters (e.g. AppDirectory, env vars) | `CustomActions/CustomActions.cpp` → `NssmInstallService()` |
| Add a firewall rule | Add a `<util:FirewallException>` element in `Components.wxs` |
| Add a Start Menu shortcut | Add a `<Shortcut>` under `AppMenuFolder` in `Components.wxs` |
| Brand the installer bitmap | Replace `WixUI_Bmp_Banner` in `UI.wxs` with your own `Binary` ref |
| Multi-language | Add `<WixLocalization>` files and `-loc` flag to `wix build` |

---

## Password security notes

- The password is **never stored in plain text** anywhere
- SHA-256 hash is computed in-memory inside the CA DLL before anything is written
- Plain-text MSI properties (`INSTALL_PASSWORD`, `REMOVAL_PASSWORD`) are wiped immediately after hashing
- The deferred execute-sequence action `VerifyPassword` re-reads and re-checks the hash from the registry even if the UI was bypassed, blocking silent removals
