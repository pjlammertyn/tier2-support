//go:build !windows

package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"

	"tier2-support/internal/protocol"
)

func validateNoReparsePoints(target string) error {
	clean := filepath.Clean(target)
	if clean == "" || clean == "." {
		return nil
	}
	cur := "/"
	if !filepath.IsAbs(clean) {
		cur = ""
	}
	for _, seg := range strings.Split(clean, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = filepath.Join(cur, seg)
		}
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlinks are not allowed")
		}
	}
	return nil
}

func openReadOnlyNoShareWrite(cleanPath string) (*os.File, error) {
	if err := validateNoReparsePoints(cleanPath); err != nil {
		return nil, err
	}
	return os.Open(cleanPath)
}

func commitUploadedFile(tmpPath, destPath string, overwrite bool) error {
	if err := validateNoReparsePoints(destPath); err != nil {
		return err
	}
	if !overwrite {
		if err := os.Link(tmpPath, destPath); err != nil {
			return err
		}
		_ = os.Remove(tmpPath)
		return nil
	}
	return os.Rename(tmpPath, destPath)
}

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

func execFileTransferWithPAM(_ context.Context, _ *Agent, stream net.Conn, req protocol.FileTransferRequest) {
	if req.Credentials != nil {
		req.Credentials.Password = ""
	}
	writeFileErr(stream, "ERR_UNSUPPORTED_OS", "Windows PAM elevation for file transfer is only supported on Windows endpoints")
}

func execFileTransferAsConsoleUser(_ context.Context, _ *Agent, stream net.Conn, req protocol.FileTransferRequest) {
	if req.Credentials != nil {
		req.Credentials.Password = ""
	}
	writeFileErr(stream, "ERR_UNSUPPORTED_OS", "Windows interactive user file worker is only supported on Windows endpoints")
}
