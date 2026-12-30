//go:build windows

package agent

import (
	"encoding/binary"
	"fmt"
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

func verifyLoopbackUDPOwner(port int, expectedBinPath string) error {
	expectedClean := filepath.Clean(strings.TrimSpace(expectedBinPath))
	if expectedClean == "" {
		return nil
	}
	var size uint32
	_, _, _ = procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, 2, 1, 0) // AF_INET=2, UDP_TABLE_OWNER_PID=1
	if size == 0 {
		return fmt.Errorf("GetExtendedUdpTable size query failed")
	}
	buf := make([]byte, size)
	r1, _, err := procGetExtendedUdpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		2,
		1,
		0,
	)
	if r1 != 0 {
		return fmt.Errorf("GetExtendedUdpTable failed (%d): %w", r1, err)
	}
	numEntries := binary.LittleEndian.Uint32(buf[:4])
	rowSize := unsafe.Sizeof(mibUDPRowOwnerPID{})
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
		img, qErr := queryProcessImagePath(row.OwningPid)
		if qErr != nil {
			continue
		}
		if strings.EqualFold(filepath.Clean(img), expectedClean) {
			return nil
		}
	}
	return fmt.Errorf("UDP port %d is not owned by verified %s", port, expectedClean)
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
