//go:build !windows

package agent

import (
	"net"
	"os"

	"tier2-support/internal/protocol"
)

func listRootEntries() []protocol.FileEntry {
	info, err := os.Stat("/")
	entry := protocol.FileEntry{
		Name:  "/",
		Path:  "/",
		IsDir: true,
	}
	if err == nil {
		entry.ModTime = info.ModTime().UTC()
	}
	return []protocol.FileEntry{entry}
}

func execFileTransferWithPAM(stream net.Conn, req protocol.FileTransferRequest) {
	if req.Credentials != nil {
		req.Credentials.Password = ""
	}
	writeFileErr(stream, "ERR_UNSUPPORTED_OS", "Windows PAM elevation for file transfer is only supported on Windows endpoints")
}

func execFileTransferAsConsoleUser(stream net.Conn, req protocol.FileTransferRequest) {
	if req.Credentials != nil {
		req.Credentials.Password = ""
	}
	writeFileErr(stream, "ERR_UNSUPPORTED_OS", "Windows interactive user file worker is only supported on Windows endpoints")
}
