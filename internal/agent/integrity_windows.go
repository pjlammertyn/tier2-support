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
	wintrustDLL        = windows.NewLazySystemDLL("wintrust.dll")
	procWinVerifyTrust = wintrustDLL.NewProc("WinVerifyTrust")

	crypt32DLL           = windows.NewLazySystemDLL("crypt32.dll")
	procCryptQueryObject = crypt32DLL.NewProc("CryptQueryObject")

	iphlpapiDLL              = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable  = iphlpapiDLL.NewProc("GetExtendedTcpTable")
)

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

// VerifyBinaryIntegrity verifies filePath's SHA-256 digest and Windows Authenticode signature/thumbprint.
func VerifyBinaryIntegrity(filePath, expectedSHA256, expectedThumbprint string) error {
	cleanPath := filepath.Clean(filePath)
	normSHA := strings.ToLower(strings.TrimSpace(expectedSHA256))
	normThumb := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(expectedThumbprint), ":", ""))
	statKey := cleanPath + "|" + normSHA + "|" + normThumb

	info, statErr := os.Stat(cleanPath)
	if statErr == nil {
		integrityCacheMu.Lock()
		entry, ok := integrityCache[statKey]
		integrityCacheMu.Unlock()
		if ok && time.Now().Before(entry.expiresAt) && entry.size == info.Size() && entry.modTime.Equal(info.ModTime()) {
			return nil
		}
	}

	var actualSHA string
	if normSHA != "" || normThumb != "" {
		actual, err := ComputeFileSHA256(cleanPath)
		if err != nil {
			return fmt.Errorf("computing SHA-256 for %q: %w", filePath, err)
		}
		actualSHA = strings.ToLower(actual)
		if normSHA != "" && !strings.EqualFold(actualSHA, normSHA) {
			return fmt.Errorf("SHA-256 mismatch for %q: got %s, want %s", filePath, actual, expectedSHA256)
		}
	}

	if normThumb != "" {
		authKey := actualSHA + "|" + normThumb
		integrityCacheMu.Lock()
		authEntry, ok := authCodeCache[authKey]
		integrityCacheMu.Unlock()
		if !ok || !time.Now().Before(authEntry.expiresAt) {
			if err := VerifyAuthenticode(cleanPath, expectedThumbprint); err != nil {
				return err
			}
			integrityCacheMu.Lock()
			authCodeCache[authKey] = authenticodeCacheEntry{expiresAt: time.Now().Add(authenticodeCacheTTL)}
			integrityCacheMu.Unlock()
		}
	}

	if statErr == nil {
		integrityCacheMu.Lock()
		integrityCache[statKey] = integrityStatEntry{
			size:      info.Size(),
			modTime:   info.ModTime(),
			expiresAt: time.Now().Add(integrityStatCacheTTL),
		}
		integrityCacheMu.Unlock()
	}
	return nil
}

// VerifyAuthenticode validates the Authenticode signature via WinVerifyTrust and optionally checks signer thumbprint.
func VerifyAuthenticode(filePath, expectedThumbprint string) error {
	pathPtr, err := windows.UTF16PtrFromString(filePath)
	if err != nil {
		return err
	}
	fileInfo := winTrustFileInfo{
		cbStruct:      uint32(unsafe.Sizeof(winTrustFileInfo{})),
		pcwszFilePath: pathPtr,
	}
	runVerify := func(provFlags uint32) (uintptr, error) {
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
		data.dwStateAction = 2 // WTD_STATEACTION_CLOSE
		_, _, _ = procWinVerifyTrust.Call(
			0,
			uintptr(unsafe.Pointer(&winTrustActionGenericVerifyV2)),
			uintptr(unsafe.Pointer(&data)),
		)
		return ret, callErr
	}

	ret, callErr := runVerify(wtdCacheOnlyURLRetrieval)
	if ret != 0 {
		// Fall back once to online CRL/OCSP retrieval if the chain/CRL isn't locally cached yet.
		ret, callErr = runVerify(0)
	}
	if ret != 0 {
		return fmt.Errorf("WinVerifyTrust failed for %q: 0x%x (%v)", filePath, ret, callErr)
	}

	normExpected := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(expectedThumbprint), ":", ""))
	if normExpected == "" {
		return nil
	}

	// Extract embedded PKCS#7 certificate store via CryptQueryObject and verify thumbprint match.
	var encType, contentType, formatType uint32
	var certStore windows.Handle
	r1, _, qErr := procCryptQueryObject.Call(
		1, // CERT_QUERY_OBJECT_FILE
		uintptr(unsafe.Pointer(pathPtr)),
		1<<10, // CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED
		1<<1,  // CERT_QUERY_FORMAT_FLAG_BINARY
		0,
		uintptr(unsafe.Pointer(&encType)),
		uintptr(unsafe.Pointer(&contentType)),
		uintptr(unsafe.Pointer(&formatType)),
		uintptr(unsafe.Pointer(&certStore)),
		0,
		0,
	)
	if r1 == 0 || certStore == 0 {
		return fmt.Errorf("CryptQueryObject failed for %q: %w", filePath, qErr)
	}
	defer func() { _ = windows.CertCloseStore(certStore, 0) }()

	var prev *windows.CertContext
	matched := false
	for {
		certCtx, enumErr := windows.CertEnumCertificatesInStore(certStore, prev)
		if enumErr != nil || certCtx == nil {
			break
		}
		encoded := unsafe.Slice(certCtx.EncodedCert, certCtx.Length)
		sum := sha1.Sum(encoded)
		thumb := strings.ToUpper(hex.EncodeToString(sum[:]))
		if thumb == normExpected {
			matched = true
			_ = windows.CertFreeCertificateContext(certCtx)
			break
		}
		prev = certCtx
	}
	if !matched {
		return fmt.Errorf("Authenticode signer thumbprint mismatch for %q (want %s)", filePath, normExpected)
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

// HasInboundFirewallBlockRule reports whether Windows Firewall has an active, all-profile
// inbound Block rule targeting binPath across local or GPO policy stores.
func HasInboundFirewallBlockRule(binPath string) bool {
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
		// 127.0.0.1 in network byte order (little-endian uint32 = 0x0100007F).
		if row.LocalAddr == 0x0100007F {
			continue
		}
		if !sessionActive {
			return true, fmt.Sprintf("TCP port %d bound to non-loopback interface without an active session; terminated", expectedPort), nil
		}
		if trPIDs == nil {
			trPIDs = make(map[uint32]struct{})
			for _, pid := range findProcessIDsByName("tailremote.exe") {
				trPIDs[pid] = struct{}{}
			}
		}
		if _, ownedByTR := trPIDs[row.OwningPid]; !ownedByTR {
			return true, fmt.Sprintf("TCP port %d bound to non-loopback interface by unexpected PID %d; terminated", expectedPort, row.OwningPid), nil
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
	return false, "", nil
}
