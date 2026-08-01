#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <msiquery.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <atomic>

#pragma comment(lib, "msi.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

// ---------------------------------------------------------------------------
// Global watchdog shutdown flag — set to true by TaskRemove so the watchdog
// loop exits cleanly before the scheduled task is deleted.
// ---------------------------------------------------------------------------
static std::atomic<bool> g_WatchdogStop{ false };

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static std::wstring GetProp(MSIHANDLE h, const wchar_t* name) {
    DWORD len = 0;
    MsiGetPropertyW(h, name, L"", &len);
    if (!len) return L"";
    std::wstring buf(++len, L'\0');
    MsiGetPropertyW(h, name, &buf[0], &len);
    buf.resize(len);
    return buf;
}

static void SetProp(MSIHANDLE h, const wchar_t* name, const std::wstring& val) {
    MsiSetPropertyW(h, name, val.c_str());
}

static void Log(MSIHANDLE h, const std::wstring& msg) {
    MSIHANDLE rec = MsiCreateRecord(1);
    MsiRecordSetStringW(rec, 0, (L"[CA] " + msg).c_str());
    MsiProcessMessage(h, INSTALLMESSAGE_INFO, rec);
    MsiCloseHandle(rec);
}

static std::wstring Sha256Hex(const std::wstring& input) {
    BCRYPT_ALG_HANDLE  hAlg  = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::wstring result;

    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
        return L"";

    DWORD cbHash = 0, cbData = 0;
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PUCHAR)&cbHash, sizeof(DWORD), &cbData, 0);

    std::vector<BYTE> hash(cbHash);
    if (BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0))) {
        int utf8Len = WideCharToMultiByte(CP_UTF8, 0, input.c_str(), -1, nullptr, 0, nullptr, nullptr);
        std::vector<char> utf8(utf8Len);
        WideCharToMultiByte(CP_UTF8, 0, input.c_str(), -1, utf8.data(), utf8Len, nullptr, nullptr);

        BCryptHashData(hHash, (PUCHAR)utf8.data(), (ULONG)(utf8Len - 1), 0);
        BCryptFinishHash(hHash, hash.data(), cbHash, 0);
        BCryptDestroyHash(hHash);

        std::wostringstream oss;
        for (auto b : hash)
            oss << std::hex << std::setw(2) << std::setfill(L'0') << (int)b;
        result = oss.str();
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return result;
}

static std::wstring ParseData(const std::wstring& data, const std::wstring& key) {
    std::wstring token = key + L"=";
    size_t pos = data.find(token);
    if (pos == std::wstring::npos) return L"";
    pos += token.size();
    size_t end = data.find(L';', pos);
    return (end == std::wstring::npos) ? data.substr(pos) : data.substr(pos, end - pos);
}

static std::wstring RegReadString(HKEY root, const std::wstring& key, const std::wstring& name) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, key.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return L"";
    DWORD cb = 0;
    RegQueryValueExW(hKey, name.c_str(), nullptr, nullptr, nullptr, &cb);
    if (cb == 0) { RegCloseKey(hKey); return L""; }
    std::wstring buf(cb / sizeof(wchar_t), L'\0');
    RegQueryValueExW(hKey, name.c_str(), nullptr, nullptr, (LPBYTE)&buf[0], &cb);
    RegCloseKey(hKey);
    // Trim embedded null terminator if present
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return buf;
}

static void RegWriteDword(HKEY root, const std::wstring& key, const std::wstring& name, DWORD value) {
    HKEY hKey = nullptr;
    DWORD disp = 0;
    if (RegCreateKeyExW(root, key.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hKey, &disp) == ERROR_SUCCESS) {
        RegSetValueExW(hKey, name.c_str(), 0, REG_DWORD, (const BYTE*)&value, sizeof(DWORD));
        RegCloseKey(hKey);
    }
}

static DWORD RegReadDword(HKEY root, const std::wstring& key, const std::wstring& name, DWORD defaultVal = 0) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, key.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return defaultVal;
    DWORD value = defaultVal, cb = sizeof(DWORD);
    RegQueryValueExW(hKey, name.c_str(), nullptr, nullptr, (LPBYTE)&value, &cb);
    RegCloseKey(hKey);
    return value;
}

// ---------------------------------------------------------------------------
// RunProcess — launches a System32 executable and waits for it.
// timeoutMs = 0 means wait forever; otherwise waits up to timeoutMs then
// returns 0xFFFFFFFE (timeout sentinel).
// ---------------------------------------------------------------------------
static DWORD RunProcess(const std::wstring& exe,
                        const std::wstring& args,
                        MSIHANDLE            hLog    = 0,
                        DWORD                timeoutMs = 0)
{
    PVOID oldWow64Value = nullptr;
    typedef BOOL(WINAPI* LPFN_DisableRedir)(PVOID*);
    typedef BOOL(WINAPI* LPFN_RevertRedir)(PVOID);

    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    auto pDisable = (LPFN_DisableRedir)GetProcAddress(hKernel32, "Wow64DisableWow64FsRedirection");
    auto pRevert  = (LPFN_RevertRedir) GetProcAddress(hKernel32, "Wow64RevertWow64FsRedirection");

    if (pDisable) pDisable(&oldWow64Value);

    std::wstring cmdLine = L"\"C:\\Windows\\System32\\" + exe + L"\" " + args;

    STARTUPINFOW si = {};
    PROCESS_INFORMATION pi = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    BOOL created = CreateProcessW(nullptr, &cmdLine[0],
                                  nullptr, nullptr, FALSE,
                                  CREATE_NO_WINDOW, nullptr, nullptr,
                                  &si, &pi);

    if (pRevert) pRevert(oldWow64Value);
    if (!created) return 0xFFFFFFFF;

    DWORD waitResult = WaitForSingleObject(pi.hProcess, timeoutMs == 0 ? INFINITE : timeoutMs);
    DWORD exitCode   = 0;

    if (waitResult == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 0);
        exitCode = 0xFFFFFFFE; // timeout sentinel
    } else {
        GetExitCodeProcess(pi.hProcess, &exitCode);
    }

    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return exitCode;
}

// ---------------------------------------------------------------------------
// IsProcessRunning — scans the process list for a given exe name.
// ---------------------------------------------------------------------------
static bool IsProcessRunning(const std::wstring& procName) {
    bool found = false;
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(hSnap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, procName.c_str()) == 0) {
                found = true;
                break;
            }
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);
    return found;
}

// ---------------------------------------------------------------------------
// KillProcess — forcefully terminates every instance of a named process.
// ---------------------------------------------------------------------------
static void KillProcess(const std::wstring& procName) {
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return;

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(hSnap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, procName.c_str()) == 0) {
                HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                if (hProc) {
                    TerminateProcess(hProc, 0);
                    CloseHandle(hProc);
                }
            }
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);
}

// ---------------------------------------------------------------------------
// WatchdogThread context — passed via HeapAlloc so the spawning CA can
// return (async-no-wait) while the thread keeps running in the DLL.
// ---------------------------------------------------------------------------
struct WatchdogCtx {
    std::wstring task;
    std::wstring procName;
    std::wstring regKey;        // HKLM key to read the "Uninstalling" flag
    ULONG        maxRestarts;   // 0 = infinite
    DWORD        pollMs;        // check interval in milliseconds
    DWORD        gracePeriodMs; // how long to wait after a restart before re-checking
    DWORD        backoffCapMs;  // maximum backoff ceiling
};

// ---------------------------------------------------------------------------
// WatchdogThreadProc — the actual resilient restart loop.
//
// Strategy:
//   1. Every pollMs, check whether procName is in the process list.
//   2. If not found, fire schtasks /run to relaunch it.
//   3. Apply exponential backoff on consecutive failures so we don't hammer
//      a permanently-broken binary; reset backoff when the process stays up.
//   4. Honour g_WatchdogStop (set by TaskRemove) and the "Uninstalling"
//      registry flag so we don't fight the uninstaller.
// ---------------------------------------------------------------------------
static DWORD WINAPI WatchdogThreadProc(LPVOID lpParam) {
    WatchdogCtx* ctx = reinterpret_cast<WatchdogCtx*>(lpParam);

    ULONG consecutiveCrashes = 0;
    ULONG totalRestarts       = 0;
    DWORD currentBackoff      = ctx->gracePeriodMs;

    while (!g_WatchdogStop.load()) {
        // Check the registry uninstalling flag
        if (!ctx->regKey.empty()) {
            DWORD uninstalling = RegReadDword(HKEY_LOCAL_MACHINE, ctx->regKey, L"Uninstalling", 0);
            if (uninstalling) break;
        }

        // Check if we have hit the restart cap
        if (ctx->maxRestarts > 0 && totalRestarts >= ctx->maxRestarts) break;

        if (!IsProcessRunning(ctx->procName)) {
            ++totalRestarts;
            ++consecutiveCrashes;

            // Fire the scheduled task to relaunch the process
            RunProcess(L"schtasks.exe",
                       L"/run /tn \"" + ctx->task + L"\"",
                       0,
                       10000); // 10-second timeout for schtasks itself

            // Exponential backoff: 2× each consecutive crash, capped at backoffCapMs
            Sleep(currentBackoff);
            if (consecutiveCrashes > 1) {
                currentBackoff = min(currentBackoff * 2, ctx->backoffCapMs);
            }
        } else {
            // Process is alive — reset backoff and sleep a normal poll interval
            consecutiveCrashes = 0;
            currentBackoff     = ctx->gracePeriodMs;
            Sleep(ctx->pollMs);
        }
    }

    // Clean up heap-allocated context
    HeapFree(GetProcessHeap(), 0, ctx);
    return 0;
}

// ===========================================================================
// Exported Custom Actions
// ===========================================================================

extern "C" __declspec(dllexport) UINT __stdcall ValidatePasswordMatch(MSIHANDLE hInstall) {
    std::wstring p1 = GetProp(hInstall, L"INSTALL_PASSWORD");
    std::wstring p2 = GetProp(hInstall, L"CONFIRM_PASSWORD");

    SetProp(hInstall, L"MISMATCH", (p1 == p2) ? L"0" : L"1");

    // Zero out plaintext passwords from MSI property table immediately
    SetProp(hInstall, L"INSTALL_PASSWORD", L"");
    SetProp(hInstall, L"CONFIRM_PASSWORD", L"");

    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall VerifyRemovalPasswordUI(MSIHANDLE hInstall) {
    std::wstring removal = GetProp(hInstall, L"REMOVAL_PASSWORD");
    std::wstring mfr     = GetProp(hInstall, L"Manufacturer");
    std::wstring prod    = GetProp(hInstall, L"ProductName");
    std::wstring key     = L"SOFTWARE\\" + mfr + L"\\" + prod;

    std::wstring stored = RegReadString(HKEY_LOCAL_MACHINE, key, L"ServicePasswordHash");
    if (stored.empty()) {
        SetProp(hInstall, L"PWD_WRONG", L"0");
        return ERROR_SUCCESS;
    }

    SetProp(hInstall, L"PWD_WRONG", (Sha256Hex(removal) == stored) ? L"0" : L"1");
    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall HashPassword(MSIHANDLE hInstall) {
    std::wstring plain = GetProp(hInstall, L"INSTALL_PASSWORD");
    if (plain.empty()) return ERROR_SUCCESS;

    std::wstring hash = Sha256Hex(plain);

    // Zero out the plaintext immediately after hashing
    SecureZeroMemory(&plain[0], plain.size() * sizeof(wchar_t));
    SetProp(hInstall, L"INSTALL_PASSWORD", L"");

    if (hash.empty()) return ERROR_INSTALL_FAILURE;

    SetProp(hInstall, L"PASSWORD_HASH", hash);
    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall StoreHash(MSIHANDLE hInstall) {
    std::wstring data = GetProp(hInstall, L"CustomActionData");
    std::wstring hash = ParseData(data, L"HASH");
    std::wstring mfr  = ParseData(data, L"MFR");
    std::wstring prod = ParseData(data, L"PROD");
    std::wstring key  = L"SOFTWARE\\" + mfr + L"\\" + prod;

    if (hash.empty()) {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0,
                          KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
            RegDeleteValueW(hKey, L"ServicePasswordHash");
            RegCloseKey(hKey);
        }
        return ERROR_SUCCESS;
    }

    HKEY hKey = nullptr;
    DWORD disp = 0;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0, nullptr,
                        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE | KEY_WOW64_64KEY,
                        nullptr, &hKey, &disp) != ERROR_SUCCESS) {
        return ERROR_INSTALL_FAILURE;
    }
    DWORD cb = (DWORD)((hash.size() + 1) * sizeof(wchar_t));
    LONG rc = RegSetValueExW(hKey, L"ServicePasswordHash", 0, REG_SZ,
                             (const BYTE*)hash.c_str(), cb);
    RegCloseKey(hKey);
    return (rc != ERROR_SUCCESS) ? ERROR_INSTALL_FAILURE : ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall VerifyPassword(MSIHANDLE hInstall) {
    std::wstring removal = GetProp(hInstall, L"REMOVAL_PASSWORD");
    std::wstring mfr     = GetProp(hInstall, L"Manufacturer");
    std::wstring prod    = GetProp(hInstall, L"ProductName");
    std::wstring key     = L"SOFTWARE\\" + mfr + L"\\" + prod;

    std::wstring stored = RegReadString(HKEY_LOCAL_MACHINE, key, L"ServicePasswordHash");
    if (stored.empty()) return ERROR_SUCCESS;

    // No password supplied — launch an interactive PowerShell prompt
    if (removal.empty()) {
        Log(hInstall, L"No removal password provided. Launching interactive prompt...");

        wchar_t tempDir[MAX_PATH];
        GetTempPathW(MAX_PATH, tempDir);

        // Use GetTempFileNameW for an unpredictable filename
        wchar_t pwdFile[MAX_PATH];
        if (!GetTempFileNameW(tempDir, L"upw", 0, pwdFile)) {
            Log(hInstall, L"Failed to create temp file for password prompt.");
            return ERROR_INSTALL_USEREXIT;
        }

        // Set a restrictive ACL on the temp file — only SYSTEM and Administrators
        // (simplified: delete and let PowerShell recreate; full ACL would use SetFileSecurity)
        DeleteFileW(pwdFile);

        std::wstring pwdFilePath = pwdFile;
        std::wstring psArgs =
            L"-NoProfile -WindowStyle Hidden -Command \""
            L"Add-Type -AssemblyName Microsoft.VisualBasic; "
            L"$p = [Microsoft.VisualBasic.Interaction]::InputBox("
            L"'Enter uninstallation password to proceed:', 'Uninstallation Security'); "
            L"[System.IO.File]::WriteAllText('" + pwdFilePath + L"', $p)\"";

        // 60-second timeout for the PowerShell prompt
        DWORD psExit = RunProcess(L"powershell.exe", psArgs, hInstall, 60000);
        if (psExit == 0xFFFFFFFE) {
            Log(hInstall, L"Password prompt timed out.");
            DeleteFileW(pwdFile);
            return ERROR_INSTALL_USEREXIT;
        }

        HANDLE hFile = CreateFileW(pwdFile, GENERIC_READ, FILE_SHARE_READ,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER fileSize;
            GetFileSizeEx(hFile, &fileSize);
            if (fileSize.QuadPart > 0 && fileSize.QuadPart < 1024) {
                std::vector<char> buf((size_t)fileSize.QuadPart + 1, 0);
                DWORD bytesRead = 0;
                ReadFile(hFile, buf.data(), (DWORD)fileSize.QuadPart, &bytesRead, nullptr);
                int wlen = MultiByteToWideChar(CP_UTF8, 0, buf.data(), (int)bytesRead, nullptr, 0);
                if (wlen > 0) {
                    std::wstring wbuf(wlen, L'\0');
                    MultiByteToWideChar(CP_UTF8, 0, buf.data(), (int)bytesRead, &wbuf[0], wlen);
                    while (!wbuf.empty() && (wbuf.back() == L'\r' || wbuf.back() == L'\n'))
                        wbuf.pop_back();
                    removal = wbuf;
                }
                // Zero the read buffer before freeing
                SecureZeroMemory(buf.data(), buf.size());
            }
            CloseHandle(hFile);
        }
        DeleteFileW(pwdFile);
    }

    if (removal.empty()) {
        Log(hInstall, L"Uninstallation canceled or empty password entered.");
        MsiProcessMessage(hInstall, INSTALLMESSAGE_ERROR,
            []() { MSIHANDLE r = MsiCreateRecord(1);
                   MsiRecordSetStringW(r, 0, L"Uninstallation aborted: Password is required.");
                   return r; }());
        return ERROR_INSTALL_USEREXIT;
    }

    Log(hInstall, L"Verifying removal password...");
    if (Sha256Hex(removal) == stored) {
        SecureZeroMemory(&removal[0], removal.size() * sizeof(wchar_t));
        Log(hInstall, L"Removal password verified successfully.");
        return ERROR_SUCCESS;
    }

    SecureZeroMemory(&removal[0], removal.size() * sizeof(wchar_t));
    Log(hInstall, L"ERROR: Password mismatch.");
    MsiProcessMessage(hInstall, INSTALLMESSAGE_ERROR,
        []() { MSIHANDLE r = MsiCreateRecord(1);
               MsiRecordSetStringW(r, 0, L"Access Denied: Incorrect removal password.");
               return r; }());
    return ERROR_INSTALL_USEREXIT;
}

extern "C" __declspec(dllexport) UINT __stdcall TaskInstall(MSIHANDLE hInstall) {
    std::wstring data = GetProp(hInstall, L"CustomActionData");
    std::wstring task = ParseData(data, L"TASK");
    std::wstring exe  = ParseData(data, L"EXE");

    if (task.empty() || exe.empty()) return ERROR_INSTALL_FAILURE;

    size_t lastSlash = exe.find_last_of(L"\\/");
    std::wstring exeDir = (lastSlash != std::wstring::npos) ? exe.substr(0, lastSlash) : L"";

    wchar_t tempDir[MAX_PATH];
    GetTempPathW(MAX_PATH, tempDir);
    std::wstring xmlPath = std::wstring(tempDir) + L"Task_" + task + L".xml";

    std::wstring xmlContent =
        L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n"
        L"  <Triggers>\n"
        L"    <LogonTrigger>\n"
        L"      <Enabled>true</Enabled>\n"
        L"    </LogonTrigger>\n"
        L"  </Triggers>\n"
        L"  <Principals>\n"
        L"    <Principal id=\"Author\">\n"
        L"      <GroupId>S-1-5-32-545</GroupId>\n"
        L"      <RunLevel>HighestAvailable</RunLevel>\n"
        L"    </Principal>\n"
        L"  </Principals>\n"
        L"  <Settings>\n"
        L"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n"
        L"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n"
        L"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
        L"    <AllowHardTerminate>true</AllowHardTerminate>\n"
        L"    <StartWhenAvailable>true</StartWhenAvailable>\n"
        L"    <AllowStartOnDemand>true</AllowStartOnDemand>\n"
        L"    <Enabled>true</Enabled>\n"
        L"    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n"
        L"    <Priority>7</Priority>\n"
        L"    <RestartOnFailure>\n"
        L"      <Interval>PT30S</Interval>\n"
        L"      <Count>9999</Count>\n"
        L"    </RestartOnFailure>\n"
        L"  </Settings>\n"
        L"  <Actions Context=\"Author\">\n"
        L"    <Exec>\n"
        L"      <Command>" + exe + L"</Command>\n"
        L"      <WorkingDirectory>" + exeDir + L"</WorkingDirectory>\n"
        L"    </Exec>\n"
        L"  </Actions>\n"
        L"</Task>";

    // Write as UTF-16 LE with BOM so Task Scheduler accepts it as UTF-16
    HANDLE hFile = CreateFileW(xmlPath.c_str(), GENERIC_WRITE, 0,
                               nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return ERROR_INSTALL_FAILURE;

    // Write UTF-16 LE BOM
    const BYTE bom[] = { 0xFF, 0xFE };
    DWORD bytesWritten = 0;
    WriteFile(hFile, bom, sizeof(bom), &bytesWritten, nullptr);

    // Write the wide string (UTF-16 LE) — excluding the null terminator
    WriteFile(hFile, xmlContent.c_str(),
              (DWORD)(xmlContent.size() * sizeof(wchar_t)),
              &bytesWritten, nullptr);
    CloseHandle(hFile);

    std::wstring args = L"/create /tn \"" + task + L"\" /xml \"" + xmlPath + L"\" /f";
    DWORD rc = RunProcess(L"schtasks.exe", args, hInstall, 30000);
    DeleteFileW(xmlPath.c_str());

    return (rc == 0) ? ERROR_SUCCESS : ERROR_INSTALL_FAILURE;
}

extern "C" __declspec(dllexport) UINT __stdcall TaskStart(MSIHANDLE hInstall) {
    std::wstring data = GetProp(hInstall, L"CustomActionData");
    std::wstring task = ParseData(data, L"TASK");
    if (!task.empty())
        RunProcess(L"schtasks.exe", L"/run /tn \"" + task + L"\"", hInstall, 15000);
    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall TaskRemove(MSIHANDLE hInstall) {
    std::wstring data = GetProp(hInstall, L"CustomActionData");
    std::wstring task = ParseData(data, L"TASK");
    std::wstring mfr  = ParseData(data, L"MFR");
    std::wstring prod = ParseData(data, L"PROD");

    if (task.empty()) task = L"ClientL3Task";

    // Signal the watchdog to stop BEFORE we kill the process/task,
    // so it doesn't race to restart what we're trying to remove.
    g_WatchdogStop.store(true);

    // Also write the flag to the registry so a watchdog in a separate
    // process / DLL instance also sees it.
    if (!mfr.empty() && !prod.empty()) {
        std::wstring key = L"SOFTWARE\\" + mfr + L"\\" + prod;
        RegWriteDword(HKEY_LOCAL_MACHINE, key, L"Uninstalling", 1);
    }

    // Give the watchdog thread a moment to observe the stop flag
    Sleep(2000);

    Log(hInstall, L"Terminating process Client_L3.exe...");
    KillProcess(L"Client_L3.exe");
    RunProcess(L"taskkill.exe", L"/f /im Client_L3.exe", hInstall, 10000);

    Log(hInstall, L"Deleting scheduled task: " + task);
    DWORD rc = RunProcess(L"schtasks.exe", L"/delete /tn \"" + task + L"\" /f", hInstall, 15000);
    Log(hInstall, L"schtasks delete exit code: " + std::to_wstring(rc));

    // Clear the uninstalling flag (registry key will be cleaned up by the MSI anyway)
    if (!mfr.empty() && !prod.empty()) {
        std::wstring key = L"SOFTWARE\\" + mfr + L"\\" + prod;
        RegWriteDword(HKEY_LOCAL_MACHINE, key, L"Uninstalling", 0);
    }

    return ERROR_SUCCESS;
}

// ---------------------------------------------------------------------------
// StartWatchdog — spawns the watchdog thread and returns immediately.
// Schedule this as Execute="deferred" Return="asyncNoWait" in your WXS.
//
// CustomActionData keys:
//   TASK   = scheduled task name  (e.g. ClientL3Task)
//   PROC   = process image name   (e.g. Client_L3.exe)
//   MFR    = Manufacturer string  (for registry uninstall flag)
//   PROD   = ProductName string
//   MAX    = max restart count     (0 = infinite)
//   POLL   = poll interval ms      (default 5000)
//   GRACE  = post-restart grace ms (default 10000)
//   BCAP   = backoff ceiling ms    (default 120000 = 2 min)
// ---------------------------------------------------------------------------
extern "C" __declspec(dllexport) UINT __stdcall StartWatchdog(MSIHANDLE hInstall) {
    std::wstring data = GetProp(hInstall, L"CustomActionData");

    std::wstring task  = ParseData(data, L"TASK");
    std::wstring proc  = ParseData(data, L"PROC");
    std::wstring mfr   = ParseData(data, L"MFR");
    std::wstring prod  = ParseData(data, L"PROD");
    std::wstring maxS  = ParseData(data, L"MAX");
    std::wstring pollS = ParseData(data, L"POLL");
    std::wstring graceS= ParseData(data, L"GRACE");
    std::wstring bcapS = ParseData(data, L"BCAP");

    if (task.empty()) task = L"ClientL3Task";
    if (proc.empty()) proc = L"Client_L3.exe";

    g_WatchdogStop.store(false);

    // Allocate context on the heap — the thread owns it and frees it on exit
    WatchdogCtx* ctx = reinterpret_cast<WatchdogCtx*>(
        HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WatchdogCtx)));
    if (!ctx) return ERROR_INSTALL_FAILURE;

    ctx->task         = task;
    ctx->procName     = proc;
    ctx->regKey       = (mfr.empty() || prod.empty()) ? L"" : L"SOFTWARE\\" + mfr + L"\\" + prod;
    ctx->maxRestarts  = maxS.empty()  ? 0      : std::stoul(maxS);
    ctx->pollMs       = pollS.empty() ? 5000   : std::stoul(pollS);
    ctx->gracePeriodMs= graceS.empty()? 10000  : std::stoul(graceS);
    ctx->backoffCapMs = bcapS.empty() ? 120000 : std::stoul(bcapS);

    Log(hInstall, L"Starting watchdog for " + proc +
        L" (task=" + task +
        L", max=" + (ctx->maxRestarts ? std::to_wstring(ctx->maxRestarts) : L"infinite") +
        L", poll=" + std::to_wstring(ctx->pollMs) + L"ms)");

    HANDLE hThread = CreateThread(nullptr, 0, WatchdogThreadProc, ctx, 0, nullptr);
    if (!hThread) {
        HeapFree(GetProcessHeap(), 0, ctx);
        return ERROR_INSTALL_FAILURE;
    }

    // Detach — the thread is self-managing
    CloseHandle(hThread);
    return ERROR_SUCCESS;
}
