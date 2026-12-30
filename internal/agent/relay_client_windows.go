//go:build windows

package agent

import (
	"encoding/binary"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetExtendedUdpTable = iphlpapiDLL.NewProc("GetExtendedUdpTable")

type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPid uint32
}

func u32ToIPv4(v uint32) net.IP {
	return net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

func verifyLoopbackUDPOwner(targetIP net.IP, port int, expectedBinPath string) error {
	expectedClean := filepath.Clean(strings.TrimSpace(expectedBinPath))
	if expectedClean == "" || expectedClean == "." {
		return fmt.Errorf("expected TailRemote binary path is required to verify UDP port %d owner", port)
	}
	var size uint32
	var buf []byte
	for attempt := 0; attempt < 4; attempt++ {
		_, _, _ = procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, 2, 1, 0) // AF_INET=2, UDP_TABLE_OWNER_PID=1
		if size == 0 {
			return fmt.Errorf("GetExtendedUdpTable size query failed")
		}
		buf = make([]byte, size)
		r1, _, err := procGetExtendedUdpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			2,
			1,
			0,
		)
		if r1 == 0 {
			break
		}
		if r1 == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && attempt < 3 {
			continue
		}
		return fmt.Errorf("GetExtendedUdpTable failed (%d): %w", r1, err)
	}
	numEntries := binary.LittleEndian.Uint32(buf[:4])
	rowSize := unsafe.Sizeof(mibUDPRowOwnerPID{})
	var ownerMatched bool
	loopbackIP := net.IPv4(127, 0, 0, 1)
	if targetIP != nil {
		if ip4 := targetIP.To4(); ip4 != nil {
			targetIP = ip4
		}
	}
	for i := uint32(0); i < numEntries; i++ {
		off := 4 + uintptr(i)*rowSize
		if off+rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[off]))
		rowPort := int(uint16(row.LocalPort>>8) | uint16(row.LocalPort<<8))
		if rowPort != port {
			continue
		}
		rowIP := u32ToIPv4(row.LocalAddr)
		img, qErr := queryProcessImagePath(row.OwningPid)
		isExpected := qErr == nil && strings.EqualFold(filepath.Clean(img), expectedClean)
		isConflictAddr := rowIP.Equal(loopbackIP) || (targetIP != nil && rowIP.Equal(targetIP))
		if !isExpected && isConflictAddr {
			return fmt.Errorf("UDP %s:%d is bound by unauthorized PID %d (%s)", rowIP.String(), port, row.OwningPid, img)
		}
		if isExpected && (isConflictAddr || rowIP.Equal(net.IPv4zero)) {
			ownerMatched = true
		}
	}
	if !ownerMatched {
		return fmt.Errorf("UDP port %d is not owned by verified %s", port, expectedClean)
	}
	return nil
}

func verifyLoopbackTCPOwner(port int, expectedBinPath string) error {
	expectedClean := filepath.Clean(strings.TrimSpace(expectedBinPath))
	if expectedClean == "" || expectedClean == "." {
		return fmt.Errorf("expected TailRemote binary path is required to verify TCP port %d owner", port)
	}
	var size uint32
	var buf []byte
	for attempt := 0; attempt < 4; attempt++ {
		_, _, _ = procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, 2, 3, 0) // AF_INET=2, TCP_TABLE_OWNER_PID_LISTENER=3
		if size == 0 {
			return fmt.Errorf("GetExtendedTcpTable size query failed")
		}
		buf = make([]byte, size)
		r1, _, err := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			2,
			3,
			0,
		)
		if r1 == 0 {
			break
		}
		if r1 == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && attempt < 3 {
			continue
		}
		return fmt.Errorf("GetExtendedTcpTable failed (%d): %w", r1, err)
	}
	numEntries := binary.LittleEndian.Uint32(buf[:4])
	rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
	var ownerMatched bool
	loopbackIP := net.IPv4(127, 0, 0, 1)
	for i := uint32(0); i < numEntries; i++ {
		off := 4 + uintptr(i)*rowSize
		if off+rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[off]))
		rowPort := int(uint16(row.LocalPort>>8) | uint16(row.LocalPort<<8))
		if rowPort != port {
			continue
		}
		rowIP := u32ToIPv4(row.LocalAddr)
		img, qErr := queryProcessImagePath(row.OwningPid)
		isExpected := qErr == nil && strings.EqualFold(filepath.Clean(img), expectedClean)
		if !isExpected && rowIP.Equal(loopbackIP) {
			return fmt.Errorf("TCP 127.0.0.1:%d is shadowed by unauthorized PID %d (%s)", port, row.OwningPid, img)
		}
		if isExpected && (rowIP.Equal(loopbackIP) || rowIP.Equal(net.IPv4zero)) {
			ownerMatched = true
		}
	}
	if !ownerMatched {
		return fmt.Errorf("TCP port %d is not owned by verified %s", port, expectedClean)
	}
	return nil
}

func queryProcessImagePath(pid uint32) (string, error) {
	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(hProc) }()
	buf := make([]uint16, windows.MAX_PATH*2)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(hProc, 0, &buf[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}
