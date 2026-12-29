# Tier2 Support PAM UAC Credential Provider (`Tier2CredProvider.dll`)

Zero-dependency Win32 C++17 COM Credential Provider strictly scoped to `CPUS_CREDUI` (UAC elevation prompts on `WinSta0\Winlogon`).

## Security Properties

- **Secure Desktop remains enabled:** Runs inside `consent.exe` on `WinSta0\Winlogon` rather than disabling `PromptOnSecureDesktop` or injecting synthetic keystrokes.
- **SYSTEM-only local pipe:** Connects exclusively to `\\.\pipe\Tier2SupportUACBroker` (`SDDL D:P(A;;GA;;;SY)`, `PIPE_REJECT_REMOTE_CLIENTS`), where `Tier2SupportAgent` verifies the caller image is `%SystemRoot%\System32\consent.exe` or `LogonUI.exe`.
- **Single-use, short-lived secrets:** `T2CPOpPollStatus` never transmits passwords; `T2CPOpConsumeCred` retrieves the UTF-16LE password once when **Elevate** is clicked, packs it via `CredPackAuthenticationBufferW`, and immediately calls `SecureZeroMemory`.
- **Zero logon-screen impact:** `SetUsageScenario` returns `E_NOTIMPL` for everything except `CPUS_CREDUI`.

## Build & Register (Windows x64)

1. Open an **x64 Native Tools Command Prompt for VS** (or install MinGW-w64) and run:
   ```powershell
   .\native\cred-provider\build.ps1
   ```
   Pass `-CertThumbprint <sha1>` to Authenticode-sign the DLL for production deployments.
2. Copy `Tier2CredProvider.dll` to `C:\Program Files\Tier2Support\Tier2CredProvider.dll` on managed endpoints and register it as Administrator:
   ```powershell
   tier2-agent.exe install-cred-provider --dll "C:\Program Files\Tier2Support\Tier2CredProvider.dll"
   ```
3. To unregister:
   ```powershell
   tier2-agent.exe uninstall-cred-provider
   ```
