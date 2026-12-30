//go:build windows

package agent

import (
	"crypto/sha1" // #nosec G506 -- Windows Authenticode certificate thumbprints are SHA-1 by specification
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	wintrustDLL                        = windows.NewLazySystemDLL("wintrust.dll")
	procWinVerifyTrust                 = wintrustDLL.NewProc("WinVerifyTrust")
	procWTHelperProvDataFromStateData  = wintrustDLL.NewProc("WTHelperProvDataFromStateData")
	procWTHelperGetProvSignerFromChain = wintrustDLL.NewProc("WTHelperGetProvSignerFromChain")
	procWTHelperGetProvCertFromChain   = wintrustDLL.NewProc("WTHelperGetProvCertFromChain")

	iphlpapiDLL             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapiDLL.NewProc("GetExtendedTcpTable")
)

type cryptProviderCert struct {
	cbStruct uint32
	pCert    *windows.CertContext
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeId  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeId uint32
	RemotePort    uint32
	State         uint32
	OwningPid     uint32
}

type winTrustFileInfo struct {
	cbStruct      uint32
	pcwszFilePath *uint16
	hFile         windows.Handle
	pgKnownSubject *windows.GUID
}

type winTrustData struct {
	cbStruct            uint32
	pPolicyCallbackData unsafe.Pointer
	pSIPClientData      unsafe.Pointer
	dwUIChoice          uint32
	fdwRevocationChecks uint32
	dwUnionChoice       uint32
	pFile               *winTrustFileInfo
	dwStateAction       uint32
	hWVTStateData       windows.Handle
	pwszURLReference    *uint16
	dwProvFlags         uint32
	dwUIContext         uint32
	pSignatureSettings  unsafe.Pointer
}

var winTrustActionGenericVerifyV2 = windows.GUID{
	Data1: 0x00AAC56B,
	Data2: 0xCD44,
	Data3: 0x11d0,
	Data4: [8]byte{0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE},
}

// ComputeFileSHA256 returns the lowercase hex SHA-256 digest of filePath.
func ComputeFileSHA256(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

const (
	wtdCacheOnlyURLRetrieval = 0x00001000
	integrityStatCacheTTL    = 5 * time.Second
	authenticodeCacheTTL     = 15 * time.Minute
)

type integrityStatEntry struct {
	size      int64
	modTime   time.Time
	expiresAt time.Time
}

type authenticodeCacheEntry struct {
	expiresAt time.Time
}

var (
	integrityCacheMu sync.Mutex
	integrityCache   = make(map[string]integrityStatEntry)
	authCodeCache    = make(map[string]authenticodeCacheEntry)
)

// VerifyBinaryIntegrity verifies filePath's SHA-256 digest and Windows Authenticode signature/thumbprint
// while holding the file open with FILE_SHARE_READ to prevent TOCTOU swapping.
func VerifyBinaryIntegrity(filePath, expectedSHA256, expectedThumbprint string) error {
	hFile, err := VerifyBinaryIntegrityLocked(filePath, expectedSHA256, expectedThumbprint)
	if hFile != 0 {
		_ = windows.CloseHandle(hFile)
	}
	return err
}

// VerifyBinaryIntegrityLocked verifies filePath and returns the open FILE_SHARE_READ handle on success
// so callers can hold it across CreateProcessAsUser to prevent check-to-exec swapping.
func VerifyBinaryIntegrityLocked(filePath, expectedSHA256, expectedThumbprint string) (windows.Handle, error) {
	cleanPath := filepath.Clean(filePath)
	normSHA := strings.ToLower(strings.TrimSpace(expectedSHA256))
	normThumb := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(expectedThumbprint), ":", ""))
	if normSHA == "" && normThumb == "" {
		return 0, fmt.Errorf("integrity verification requires at least one pinned SHA-256 digest or Authenticode thumbprint for %q", filePath)
	}

	pathPtr, err := windows.UTF16PtrFromString(cleanPath)
	if err != nil {
		return 0, err
	}
	hFile, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return 0, fmt.Errorf("opening %q for integrity verification: %w", filePath, err)
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(hFile, &fi); err != nil {
		_ = windows.CloseHandle(hFile)
		return 0, fmt.Errorf("inspecting %q: %w", filePath, err)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(hFile)
		return 0, fmt.Errorf("refusing integrity verification on reparse point %q", filePath)
	}

	if normSHA != "" {
		hasher := sha256.New()
		buf := make([]byte, 64*1024)
		for {
			var n uint32
			rErr := windows.ReadFile(hFile, buf, &n, nil)
			if n > 0 {
				hasher.Write(buf[:n])
			}
			if rErr != nil {
				if errors.Is(rErr, windows.ERROR_HANDLE_EOF) {
					break
				}
				_ = windows.CloseHandle(hFile)
				return 0, fmt.Errorf("computing SHA-256 for %q: %w", filePath, rErr)
			}
			if n == 0 {
				break
			}
		}
		actualSHA := hex.EncodeToString(hasher.Sum(nil))
		if !strings.EqualFold(actualSHA, normSHA) {
			_ = windows.CloseHandle(hFile)
			return 0, fmt.Errorf("SHA-256 mismatch for %q: got %s, want %s", filePath, actualSHA, expectedSHA256)
		}
		_, _ = windows.SetFilePointer(hFile, 0, nil, windows.FILE_BEGIN)
	}

	if normThumb != "" {
		if err := verifyAuthenticodeHandle(filePath, pathPtr, hFile, normThumb); err != nil {
			_ = windows.CloseHandle(hFile)
			return 0, err
		}
	}
	return hFile, nil
}

// VerifyAuthenticode validates the Authenticode signature via WinVerifyTrust and checks the leaf signer thumbprint.
func VerifyAuthenticode(filePath, expectedThumbprint string) error {
	cleanPath := filepath.Clean(filePath)
	pathPtr, err := windows.UTF16PtrFromString(cleanPath)
	if err != nil {
		return err
	}
	hFile, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return fmt.Errorf("opening %q for Authenticode verification: %w", filePath, err)
	}
	defer func() { _ = windows.CloseHandle(hFile) }()
	normExpected := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(expectedThumbprint), ":", ""))
	return verifyAuthenticodeHandle(cleanPath, pathPtr, hFile, normExpected)
}

func verifyAuthenticodeHandle(filePath string, pathPtr *uint16, hFile windows.Handle, normExpected string) error {
	fileInfo := winTrustFileInfo{
		cbStruct:      uint32(unsafe.Sizeof(winTrustFileInfo{})),
		pcwszFilePath: pathPtr,
		hFile:         hFile,
	}
	verifyWithFlags := func(provFlags uint32) (uintptr, error) {
		data := winTrustData{
			cbStruct:            uint32(unsafe.Sizeof(winTrustData{})),
			dwUIChoice:          2, // WTD_UI_NONE
			fdwRevocationChecks: 1, // WTD_REVOKE_WHOLECHAIN
			dwUnionChoice:       1, // WTD_CHOICE_FILE
			pFile:               &fileInfo,
			dwProvFlags:         provFlags,
			dwStateAction:       1, // WTD_STATEACTION_VERIFY
		}
		ret, _, callErr := procWinVerifyTrust.Call(
			0,
			uintptr(unsafe.Pointer(&winTrustActionGenericVerifyV2)),
			uintptr(unsafe.Pointer(&data)),
		)
		defer func() {
			data.dwStateAction = 2 // WTD_STATEACTION_CLOSE
			_, _, _ = procWinVerifyTrust.Call(
				0,
				uintptr(unsafe.Pointer(&winTrustActionGenericVerifyV2)),
				uintptr(unsafe.Pointer(&data)),
			)
		}()
		if ret != 0 {
			return ret, callErr
		}
		if normExpected == "" {
			return 0, nil
		}
		provData, _, _ := procWTHelperProvDataFromStateData.Call(uintptr(data.hWVTStateData))
		if provData == 0 {
			return 1, fmt.Errorf("WTHelperProvDataFromStateData returned nil for %q", filePath)
		}
		provSigner, _, _ := procWTHelperGetProvSignerFromChain.Call(provData, 0, 0, 0)
		if provSigner == 0 {
			return 1, fmt.Errorf("WTHelperGetProvSignerFromChain returned nil for %q", filePath)
		}
		provCertPtr, _, _ := procWTHelperGetProvCertFromChain.Call(provSigner, 0)
		if provCertPtr == 0 {
			return 1, fmt.Errorf("WTHelperGetProvCertFromChain returned nil for %q", filePath)
		}
		var provCert *cryptProviderCert
		// provCertPtr points to native memory owned by WinTrust until WTD_STATEACTION_CLOSE runs.
		*(*uintptr)(unsafe.Pointer(&provCert)) = provCertPtr
		if provCert == nil || provCert.pCert == nil || provCert.pCert.EncodedCert == nil || provCert.pCert.Length == 0 {
			return 1, fmt.Errorf("missing leaf signer certificate context for %q", filePath)
		}
		encoded := unsafe.Slice(provCert.pCert.EncodedCert, provCert.pCert.Length)
		sum := sha1.Sum(encoded)
		thumb := strings.ToUpper(hex.EncodeToString(sum[:]))
		if thumb != normExpected {
			return 1, fmt.Errorf("Authenticode leaf signer thumbprint mismatch for %q: got %s, want %s", filePath, thumb, normExpected)
		}
		return 0, nil
	}

	ret, callErr := verifyWithFlags(wtdCacheOnlyURLRetrieval)
	if ret != 0 && !strings.Contains(fmt.Sprint(callErr), "thumbprint mismatch") {
		ret, callErr = verifyWithFlags(0)
	}
	if ret != 0 {
		return fmt.Errorf("Authenticode verification failed for %q: 0x%x (%v)", filePath, ret, callErr)
	}
	return nil
}

// IsTailRemoteRunning checks via Toolhelp32 whether any tailremote.exe process is active.
func IsTailRemoteRunning() bool {
	pids := findProcessIDsByName("tailremote.exe")
	return len(pids) > 0
}

// KillTailRemoteProcesses terminates all running tailremote.exe processes.
func KillTailRemoteProcesses() error {
	pids := findProcessIDsByName("tailremote.exe")
	var firstErr error
	for _, pid := range pids {
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := windows.TerminateProcess(h, 1); err != nil && firstErr == nil {
			firstErr = err
		}
		_ = windows.CloseHandle(h)
	}
	return firstErr
}

func findProcessIDsByName(targetExe string) []uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer func() { _ = windows.CloseHandle(snap) }()

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil
	}
	var out []uint32
	for {
		name := windows.UTF16ToString(pe.ExeFile[:])
		if strings.EqualFold(name, targetExe) {
			out = append(out, pe.ProcessID)
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return out
}

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

var firewallRuleRegistryKeys = []string{
	`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`,
	`SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules`,
}

func resolveWinAppPath(binPath string) string {
	trimmed := strings.TrimSpace(binPath)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "%") {
		return trimmed
	}
	if !filepath.IsAbs(trimmed) {
		if abs, err := filepath.Abs(trimmed); err == nil {
			return filepath.Clean(abs)
		}
	}
	return filepath.Clean(trimmed)
}

var firewallProfileNames = []string{"DomainProfile", "StandardProfile", "PublicProfile"}

func isWindowsFirewallActive() bool {
	// Ensure MpsSvc (Windows Defender Firewall) is running.
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer func() { _ = windows.CloseServiceHandle(m) }()
	svcName, err := windows.UTF16PtrFromString("MpsSvc")
	if err != nil {
		return false
	}
	s, err := windows.OpenService(m, svcName, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	var status windows.SERVICE_STATUS
	qErr := windows.QueryServiceStatus(s, &status)
	_ = windows.CloseServiceHandle(s)
	if qErr != nil || status.CurrentState != windows.SERVICE_RUNNING {
		return false
	}

	for _, prof := range firewallProfileNames {
		enabled := false
		for _, base := range []string{
			`SOFTWARE\Policies\Microsoft\WindowsFirewall\` + prof,
			`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\` + prof,
		} {
			k, kErr := registry.OpenKey(registry.LOCAL_MACHINE, base, registry.QUERY_VALUE)
			if kErr != nil {
				continue
			}
			val, _, vErr := k.GetIntegerValue("EnableFirewall")
			_ = k.Close()
			if vErr == nil {
				enabled = (val == 1)
				break // GPO takes precedence over local store when present
			}
		}
		if !enabled {
			return false
		}
	}
	return true
}

// HasInboundFirewallBlockRule reports whether Windows Firewall is running/enabled across all profiles
// and has an active, all-profile inbound Block rule targeting binPath across local or GPO policy stores.
func HasInboundFirewallBlockRule(binPath string) bool {
	if !isWindowsFirewallActive() {
		return false
	}
	resolved := resolveWinAppPath(binPath)
	if normalizeWinAppPath(resolved) == "" {
		return false
	}
	for _, subkey := range firewallRuleRegistryKeys {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, subkey, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, err := k.ReadValueNames(0)
		if err == nil {
			for _, name := range names {
				val, _, err := k.GetStringValue(name)
				if err == nil && matchesInboundBlockRule(val, resolved) {
					_ = k.Close()
					return true
				}
			}
		}
		_ = k.Close()
	}
	return false
}

func hasInboundAllowRule(binPath string) bool {
	resolved := resolveWinAppPath(binPath)
	if normalizeWinAppPath(resolved) == "" {
		return false
	}
	for _, subkey := range firewallRuleRegistryKeys {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, subkey, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, err := k.ReadValueNames(-1)
		if err == nil {
			for _, name := range names {
				val, _, err := k.GetStringValue(name)
				if err == nil && matchesInboundAllowRule(val, resolved) {
					_ = k.Close()
					return true
				}
			}
		}
		_ = k.Close()
	}
	return false
}

func runNetshCmdLine(netshPath, cmdLine string) ([]byte, error) {
	cmd := exec.Command(netshPath) // #nosec G204 -- netshPath is fixed to %SystemRoot%\System32\netsh.exe
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:    cmdLine,
		HideWindow: true,
	}
	return cmd.CombinedOutput()
}

// EnsureInboundFirewallBlockRule verifies that an active inbound Windows Firewall Block rule
// exists for binPath (with no active TailRemote inbound Allow rules), creating or repairing
// TailRemoteBlockFirewallRuleName via netsh when missing or disabled.
func EnsureInboundFirewallBlockRule(binPath string) error {
	absPath := resolveWinAppPath(binPath)
	if absPath == "" {
		return nil
	}
	if HasInboundFirewallBlockRule(absPath) && !hasInboundAllowRule(absPath) {
		return nil
	}

	sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	netshPath := filepath.Clean(filepath.Join(sysRoot, "System32", "netsh.exe"))
	for _, ruleName := range []string{
		"TailRemote (TCP)",
		"TailRemote (UDP)",
		TailRemoteBlockFirewallRuleName,
		"Tier2 Support - Block TailRemote Inbound",
	} {
		_, _ = runNetshCmdLine(netshPath, buildNetshDeleteRuleCmdLine(netshPath, ruleName))
	}

	out, err := runNetshCmdLine(netshPath, buildNetshAddBlockRuleCmdLine(netshPath, TailRemoteBlockFirewallRuleName, absPath))
	if err != nil {
		return fmt.Errorf("creating firewall block rule %s for %q: %w (%s)", TailRemoteBlockFirewallRuleName, absPath, err, strings.TrimSpace(string(out)))
	}
	if !HasInboundFirewallBlockRule(absPath) {
		return fmt.Errorf("firewall block rule %s created for %q but registry verification failed", TailRemoteBlockFirewallRuleName, absPath)
	}
	return nil
}

// DisableTailRemoteStartup removes TailRemote auto-start entries across HKLM and loaded HKU hives
// and marks ConfiguredLoginItem=1 so TailRemote does not re-enable Launch at login on first launch.
func DisableTailRemoteStartup() error {
	var firstErr error
	recordErr := func(err error) {
		if err == nil || errors.Is(err, registry.ErrNotExist) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return
		}
		if firstErr == nil {
			firstErr = err
		}
	}

	recordErr(scrubRunKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`))
	recordErr(scrubRunKey(registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`))
	recordErr(scrubStartupApprovedKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`))

	if uKey, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS); err == nil {
		subkeys, enumErr := uKey.ReadSubKeyNames(-1)
		_ = uKey.Close()
		recordErr(enumErr)
		for _, sid := range subkeys {
			if sid == "" || strings.HasSuffix(strings.ToLower(sid), "_classes") {
				continue
			}
			recordErr(markConfiguredLoginItem(registry.USERS, sid+`\Software\TailRemote`))
			recordErr(scrubRunKey(registry.USERS, sid+`\Software\Microsoft\Windows\CurrentVersion\Run`))
			recordErr(scrubStartupApprovedKey(registry.USERS, sid+`\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`))
		}
	} else {
		recordErr(err)
	}

	if progData := strings.TrimSpace(os.Getenv("ProgramData")); progData != "" {
		lnk := filepath.Join(progData, `Microsoft\Windows\Start Menu\Programs\Startup\TailRemote.lnk`)
		if rmErr := os.Remove(lnk); rmErr != nil && !os.IsNotExist(rmErr) && !errors.Is(rmErr, windows.ERROR_ACCESS_DENIED) && firstErr == nil {
			firstErr = rmErr
		}
	}
	return firstErr
}

func scrubRunKey(root registry.Key, subkey string) error {
	k, err := registry.OpenKey(root, subkey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()

	names, err := k.ReadValueNames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		val, _, _ := k.GetStringValue(name)
		if isTailRemoteStartupEntry(name, val) {
			if delErr := k.DeleteValue(name); delErr != nil && !errors.Is(delErr, registry.ErrNotExist) {
				return delErr
			}
		}
	}
	return nil
}

func scrubStartupApprovedKey(root registry.Key, subkey string) error {
	k, err := registry.OpenKey(root, subkey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()

	names, err := k.ReadValueNames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		if strings.EqualFold(strings.TrimSpace(name), "TailRemote") {
			if delErr := k.DeleteValue(name); delErr != nil && !errors.Is(delErr, registry.ErrNotExist) {
				return delErr
			}
		}
	}
	return nil
}

func markConfiguredLoginItem(root registry.Key, subkey string) error {
	k, _, err := registry.CreateKey(root, subkey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	return k.SetDWordValue("ConfiguredLoginItem", 1)
}

// CheckRogueListeners inspects IPv4 TCP listeners on expectedPort and returns true if any non-loopback listener exists.
func CheckRogueListeners(expectedPort int) (bool, error) {
	rogue, _, err := CheckRogueListenersForSession(expectedPort, false, "")
	return rogue, err
}

// CheckRogueListenersForSession verifies IPv4 TCP listeners on expectedPort. Outside an active session,
// any non-loopback listener is flagged. During an active session, a non-loopback listener owned by
// tailremote.exe is permitted only when an active inbound Block firewall rule covers tailRemoteBinPath.
func CheckRogueListenersForSession(expectedPort int, sessionActive bool, tailRemoteBinPath string) (bool, string, error) {
	var size uint32
	r1, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, 2, 5, 0) // AF_INET=2, TCP_TABLE_OWNER_PID_ALL=5
	if size == 0 {
		return false, "", fmt.Errorf("GetExtendedTcpTable size query failed (%d)", r1)
	}
	buf := make([]byte, size)
	r1, _, err := procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		2,
		5,
		0,
	)
	if r1 != 0 {
		return false, "", fmt.Errorf("GetExtendedTcpTable failed (%d): %w", r1, err)
	}

	var trPIDs map[uint32]struct{}
	var fwBlockChecked, fwBlockOK bool

	numEntries := binary.LittleEndian.Uint32(buf[:4])
	rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
	for i := uint32(0); i < numEntries; i++ {
		off := 4 + uintptr(i)*rowSize
		if off+rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[off]))
		if row.State != 2 { // MIB_TCP_STATE_LISTEN
			continue
		}
		port := uint16(row.LocalPort>>8) | uint16(row.LocalPort<<8)
		if int(port) != expectedPort {
			continue
		}
		if !sessionActive {
			if row.LocalAddr == 0x0100007F {
				return true, fmt.Sprintf("TCP port %d bound to loopback without an active session; terminated", expectedPort), nil
			}
			return true, fmt.Sprintf("TCP port %d bound to non-loopback interface without an active session; terminated", expectedPort), nil
		}
		if trPIDs == nil {
			trPIDs = make(map[uint32]struct{})
			for _, pid := range findProcessIDsByName("tailremote.exe") {
				trPIDs[pid] = struct{}{}
			}
		}
		if _, ownedByTR := trPIDs[row.OwningPid]; !ownedByTR {
			return true, fmt.Sprintf("TCP port %d bound by unexpected PID %d; terminated", expectedPort, row.OwningPid), nil
		}
		if tailRemoteBinPath != "" {
			if img, qErr := queryProcessImagePath(row.OwningPid); qErr != nil || !strings.EqualFold(filepath.Clean(img), filepath.Clean(tailRemoteBinPath)) {
				return true, fmt.Sprintf("TCP port %d bound by unverified image for PID %d; terminated", expectedPort, row.OwningPid), nil
			}
		}
		// 127.0.0.1 in network byte order (little-endian uint32 = 0x0100007F).
		if row.LocalAddr == 0x0100007F {
			continue
		}
		if !fwBlockChecked {
			fwBlockChecked = true
			fwBlockOK = HasInboundFirewallBlockRule(tailRemoteBinPath)
			if !fwBlockOK {
				if repairErr := EnsureInboundFirewallBlockRule(tailRemoteBinPath); repairErr == nil && HasInboundFirewallBlockRule(tailRemoteBinPath) {
					fwBlockOK = true
					slog.Warn("re-enforced TailRemote inbound firewall block rule after TailRemote modified it", "bin_path", tailRemoteBinPath)
				} else if repairErr != nil {
					slog.Warn("failed re-enforcing TailRemote inbound firewall block rule", "bin_path", tailRemoteBinPath, "error", repairErr)
				}
			}
		}
		if !fwBlockOK {
			return true, fmt.Sprintf("TCP port %d bound to non-loopback interface by tailremote.exe without an active Windows Firewall inbound block rule (re-run deploy-endpoint.ps1); terminated", expectedPort), nil
		}
	}
	var size6 uint32
	_, _, _ = procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size6)), 0, 23, 5, 0)
	if size6 > 0 {
		buf6 := make([]byte, size6)
		if r6, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf6[0])), uintptr(unsafe.Pointer(&size6)), 0, 23, 5, 0); r6 == 0 && len(buf6) >= 4 {
			loopback6 := [16]byte{15: 1}
			num6 := binary.LittleEndian.Uint32(buf6[:4])
			rowSize6 := unsafe.Sizeof(mibTCP6RowOwnerPID{})
			for i := uint32(0); i < num6; i++ {
				off := 4 + uintptr(i)*rowSize6
				if off+rowSize6 > uintptr(len(buf6)) {
					break
				}
				row := (*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf6[off]))
				if row.State != 2 {
					continue
				}
				port := uint16(row.LocalPort>>8) | uint16(row.LocalPort<<8)
				if int(port) != expectedPort {
					continue
				}
				if !sessionActive {
					return true, fmt.Sprintf("TCPv6 port %d bound without an active session; terminated", expectedPort), nil
				}
				if trPIDs == nil {
					trPIDs = make(map[uint32]struct{})
					for _, pid := range findProcessIDsByName("tailremote.exe") {
						trPIDs[pid] = struct{}{}
					}
				}
				if _, ownedByTR := trPIDs[row.OwningPid]; !ownedByTR {
					return true, fmt.Sprintf("TCPv6 port %d bound by unexpected PID %d; terminated", expectedPort, row.OwningPid), nil
				}
				if img, qErr := queryProcessImagePath(row.OwningPid); qErr != nil || (tailRemoteBinPath != "" && !strings.EqualFold(filepath.Clean(img), filepath.Clean(tailRemoteBinPath))) {
					return true, fmt.Sprintf("TCPv6 port %d bound by unexpected PID %d; terminated", expectedPort, row.OwningPid), nil
				}
				if row.LocalAddr == loopback6 {
					continue
				}
				if !fwBlockChecked {
					fwBlockChecked = true
					fwBlockOK = HasInboundFirewallBlockRule(tailRemoteBinPath)
					if !fwBlockOK {
						if repairErr := EnsureInboundFirewallBlockRule(tailRemoteBinPath); repairErr == nil && HasInboundFirewallBlockRule(tailRemoteBinPath) {
							fwBlockOK = true
							slog.Warn("re-enforced TailRemote inbound firewall block rule after IPv6 listener check", "bin_path", tailRemoteBinPath)
						} else if repairErr != nil {
							slog.Warn("failed re-enforcing TailRemote inbound firewall block rule", "bin_path", tailRemoteBinPath, "error", repairErr)
						}
					}
				}
				if !fwBlockOK {
					return true, fmt.Sprintf("TCPv6 port %d bound to non-loopback interface without inbound firewall block rule; terminated", expectedPort), nil
				}
			}
		}
	}
	return false, "", nil
}
