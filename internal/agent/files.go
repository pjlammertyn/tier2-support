package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"tier2-support/internal/protocol"
)

const defaultAgentMaxTransferBytes = 100 << 20 // 100 MiB ceiling if caller omits MaxBytes

func writeFileResp(w io.Writer, resp protocol.FileTransferResponse) error {
	payload, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	env := protocol.Envelope{
		Type:      "FILE_RESP",
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	}
	return protocol.WriteFrame(w, env)
}

func writeFileErr(w io.Writer, code, msg string) {
	slog.Warn("agent file transfer error", "code", code, "error", msg)
	_ = writeFileResp(w, protocol.FileTransferResponse{
		OK:    false,
		Code:  code,
		Error: msg,
	})
}

func (a *Agent) handleFileTransferStream(_ context.Context, stream net.Conn) {
	defer func() { _ = stream.Close() }()

	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	env, err := protocol.ReadFrame(stream)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		writeFileErr(stream, "ERR_BAD_REQUEST", "failed reading file request header")
		return
	}

	var req protocol.FileTransferRequest
	if err := env.DecodePayload(&req); err != nil {
		writeFileErr(stream, "ERR_BAD_REQUEST", "invalid file request payload")
		return
	}

	slog.Debug("agent file transfer request", "op", req.Op, "path", req.Path, "dest_dir", req.DestDir, "filename", req.Filename, "size", req.Size, "pam", req.Credentials != nil, "user_context_only", req.UserContextOnly)
	if req.Path != "" {
		if err := validateAgentLocalPath(req.Path); err != nil {
			writeFileErr(stream, "ERR_INVALID_PATH", err.Error())
			return
		}
	}
	if req.DestDir != "" {
		if err := validateAgentLocalPath(req.DestDir); err != nil {
			writeFileErr(stream, "ERR_INVALID_PATH", err.Error())
			return
		}
	}
	if req.Credentials != nil && !req.UserContextOnly {
		execFileTransferWithPAM(stream, req)
		return
	}
	if runtime.GOOS == "windows" {
		a.mu.Lock()
		hasActive := a.activeSession != nil
		a.mu.Unlock()
		if !hasActive {
			writeFileErr(stream, protocol.ErrCodeActiveSupportSessionRequired, "an active support session is required for user-context file operations")
			return
		}
		execFileTransferAsConsoleUser(stream, req)
		return
	}
	handleFileRequest(stream, stream, req)
}

func validateAgentLocalPath(raw string) error {
	p := strings.TrimSpace(raw)
	if p == "" {
		return nil
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return errors.New("path contains invalid control characters")
		}
	}
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `//`) {
		return errors.New("UNC and device paths are not allowed")
	}
	if runtime.GOOS == "windows" {
		if len(p) < 2 || !((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) || p[1] != ':' {
			return errors.New("path must be an absolute local drive path")
		}
		if len(p) > 2 && p[2] != '\\' && p[2] != '/' {
			return errors.New("drive-relative paths are not allowed")
		}
		if strings.Contains(p[2:], ":") {
			return errors.New("alternate data streams are not allowed")
		}
	}
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return errors.New("parent directory traversal ('..') is not allowed")
		}
	}
	return nil
}

// RunFileWorker executes a single file transfer RPC on stdin/stdout inside a PAM-impersonated child process.
func RunFileWorker(r io.Reader, w io.Writer) int {
	env, err := protocol.ReadFrame(r)
	if err != nil {
		writeFileErr(w, "ERR_BAD_REQUEST", "failed reading file worker request header")
		return 1
	}
	var req protocol.FileTransferRequest
	if err := env.DecodePayload(&req); err != nil {
		writeFileErr(w, "ERR_BAD_REQUEST", "invalid file worker request payload")
		return 1
	}
	req.Credentials = nil
	handleFileRequest(r, w, req)
	return 0
}

func handleFileRequest(r io.Reader, w io.Writer, req protocol.FileTransferRequest) {
	switch req.Op {
	case protocol.FileOpList:
		handleAgentFileList(w, req)
	case protocol.FileOpMkdir:
		handleAgentFileMkdir(w, req)
	case protocol.FileOpDownload:
		handleAgentFileDownload(w, req)
	case protocol.FileOpUpload:
		handleAgentFileUpload(r, w, req)
	default:
		writeFileErr(w, "ERR_UNSUPPORTED_OP", fmt.Sprintf("unknown file operation %q", req.Op))
	}
}

func handleAgentFileList(w io.Writer, req protocol.FileTransferRequest) {
	reqPath := strings.TrimSpace(req.Path)
	if reqPath == "" {
		roots := listRootEntries()
		_ = writeFileResp(w, protocol.FileTransferResponse{
			OK:      true,
			Path:    "",
			Parent:  "",
			Entries: roots,
		})
		return
	}

	cleaned := filepath.Clean(reqPath)
	dirEntries, err := os.ReadDir(cleaned)
	if err != nil {
		writeFileErr(w, "ERR_READ_DIR", err.Error())
		return
	}

	out := make([]protocol.FileEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		info, infoErr := de.Info()
		if infoErr != nil {
			continue
		}
		out = append(out, protocol.FileEntry{
			Name:    de.Name(),
			Path:    filepath.Join(cleaned, de.Name()),
			IsDir:   de.IsDir(),
			Size:    info.Size(),
			ModTime: info.ModTime().UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})

	parent := filepath.Dir(cleaned)
	if parent == cleaned {
		parent = ""
	}
	_ = writeFileResp(w, protocol.FileTransferResponse{
		OK:      true,
		Path:    cleaned,
		Parent:  parent,
		Entries: out,
	})
}

func handleAgentFileMkdir(w io.Writer, req protocol.FileTransferRequest) {
	p := strings.TrimSpace(req.Path)
	if p == "" {
		writeFileErr(w, "ERR_INVALID_PATH", "directory path is required")
		return
	}
	cleaned := filepath.Clean(p)
	if err := os.MkdirAll(cleaned, 0o755); err != nil {
		writeFileErr(w, "ERR_MKDIR", err.Error())
		return
	}
	_ = writeFileResp(w, protocol.FileTransferResponse{
		OK:   true,
		Path: cleaned,
	})
}

func handleAgentFileDownload(w io.Writer, req protocol.FileTransferRequest) {
	p := strings.TrimSpace(req.Path)
	if p == "" {
		writeFileErr(w, "ERR_INVALID_PATH", "file path is required")
		return
	}
	cleaned := filepath.Clean(p)
	info, err := os.Stat(cleaned)
	if err != nil {
		writeFileErr(w, "ERR_NOT_FOUND", err.Error())
		return
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		writeFileErr(w, "ERR_NOT_A_FILE", "target path is not a regular file")
		return
	}

	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultAgentMaxTransferBytes
	}
	if info.Size() > maxBytes {
		writeFileErr(w, "ERR_FILE_TOO_LARGE", fmt.Sprintf("file exceeds maximum policy limit (%d bytes > %d bytes)", info.Size(), maxBytes))
		return
	}

	f, err := os.Open(cleaned)
	if err != nil {
		writeFileErr(w, "ERR_OPEN_FILE", err.Error())
		return
	}
	defer func() { _ = f.Close() }()

	hasher := sha256.New()
	n, err := io.Copy(hasher, io.LimitReader(f, info.Size()))
	if err != nil {
		writeFileErr(w, "ERR_READ_FILE", err.Error())
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		writeFileErr(w, "ERR_SEEK_FILE", err.Error())
		return
	}
	sum := hex.EncodeToString(hasher.Sum(nil))

	if err := writeFileResp(w, protocol.FileTransferResponse{
		OK:     true,
		Path:   cleaned,
		Size:   n,
		SHA256: sum,
	}); err != nil {
		return
	}

	_, _ = io.CopyN(w, f, n)
}

func handleAgentFileUpload(r io.Reader, w io.Writer, req protocol.FileTransferRequest) {
	destDir := strings.TrimSpace(req.DestDir)
	filename := strings.TrimSpace(req.Filename)
	if destDir == "" || filename == "" {
		writeFileErr(w, "ERR_INVALID_PATH", "dest_dir and filename are required")
		return
	}
	if filename == "." || filename == ".." || strings.ContainsAny(filename, `/\`) {
		writeFileErr(w, "ERR_INVALID_FILENAME", "filename must not contain path separators or traversal segments")
		return
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultAgentMaxTransferBytes
	}
	if req.Size < 0 || req.Size > maxBytes {
		writeFileErr(w, "ERR_FILE_TOO_LARGE", fmt.Sprintf("upload exceeds maximum policy limit (%d bytes)", maxBytes))
		return
	}

	cleanDir := filepath.Clean(destDir)
	if info, err := os.Stat(cleanDir); err != nil || !info.IsDir() {
		writeFileErr(w, "ERR_INVALID_DIR", "destination directory does not exist")
		return
	}
	destPath := filepath.Join(cleanDir, filename)
	if !req.Overwrite {
		if _, err := os.Stat(destPath); err == nil {
			writeFileErr(w, "ERR_ALREADY_EXISTS", fmt.Sprintf("file %s already exists and overwrite=false", destPath))
			return
		} else if !errors.Is(err, os.ErrNotExist) {
			writeFileErr(w, "ERR_STAT_DEST", err.Error())
			return
		}
	}

	tmpFile, err := os.CreateTemp(cleanDir, ".tier2-upload-*")
	if err != nil {
		writeFileErr(w, "ERR_CREATE_TEMP", err.Error())
		return
	}
	tmpPath := tmpFile.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	written, err := io.CopyBuffer(io.MultiWriter(tmpFile, hasher), io.LimitReader(r, req.Size), make([]byte, 128<<10))
	if err == nil && written != req.Size {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		writeFileErr(w, "ERR_STREAM_READ", fmt.Sprintf("short read receiving upload: %v", err))
		return
	}
	if err := tmpFile.Close(); err != nil {
		writeFileErr(w, "ERR_CLOSE_TEMP", err.Error())
		return
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if req.ExpectedSHA256 != "" && !strings.EqualFold(actualSHA, req.ExpectedSHA256) {
		writeFileErr(w, "ERR_HASH_MISMATCH", fmt.Sprintf("sha256 mismatch: expected %s got %s", req.ExpectedSHA256, actualSHA))
		return
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		writeFileErr(w, "ERR_COMMIT_FILE", err.Error())
		return
	}
	keepTmp = true
	slog.Debug("agent file upload committed", "dest_path", destPath, "size", written, "sha256", actualSHA)

	_ = writeFileResp(w, protocol.FileTransferResponse{
		OK:     true,
		Path:   destPath,
		Size:   written,
		SHA256: actualSHA,
	})
}
