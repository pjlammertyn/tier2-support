package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

func TestAgentStreamMagicDemultiplexing(t *testing.T) {
	ag := NewAgent(config.DefaultAgentConfig(), "", "1.0.0", &mockPlatform{})
	var gotTerm, gotFile, gotApp, gotUAC bool
	var wg sync.WaitGroup
	wg.Add(4)

	ag.SetTerminalStreamHandler(func(_ context.Context, conn net.Conn) {
		gotTerm = true
		_ = conn.Close()
		wg.Done()
	})
	ag.SetFileStreamHandler(func(_ context.Context, conn net.Conn) {
		gotFile = true
		_ = conn.Close()
		wg.Done()
	})
	ag.SetElevatedAppStreamHandler(func(_ context.Context, conn net.Conn) {
		gotApp = true
		_ = conn.Close()
		wg.Done()
	})
	ag.SetUACStreamHandler(func(_ context.Context, conn net.Conn) {
		gotUAC = true
		_ = conn.Close()
		wg.Done()
	})

	t1, t2 := net.Pipe()
	go ag.handleIncomingStream(context.Background(), t2)
	_, _ = t1.Write([]byte(protocol.StreamMagicTerminal))
	_ = t1.Close()

	f1, f2 := net.Pipe()
	go ag.handleIncomingStream(context.Background(), f2)
	_, _ = f1.Write([]byte(protocol.StreamMagicFileTransfer))
	_ = f1.Close()

	a1, a2 := net.Pipe()
	go ag.handleIncomingStream(context.Background(), a2)
	_, _ = a1.Write([]byte(protocol.StreamMagicElevatedApp))
	_ = a1.Close()

	u1, u2 := net.Pipe()
	go ag.handleIncomingStream(context.Background(), u2)
	_, _ = u1.Write([]byte(protocol.StreamMagicUAC))
	_ = u1.Close()

	wg.Wait()
	if !gotTerm || !gotFile || !gotApp || !gotUAC {
		t.Fatalf("expected terminal, file, elevated app, and UAC stream hooks dispatched, got term=%v file=%v app=%v uac=%v", gotTerm, gotFile, gotApp, gotUAC)
	}
}

func TestAgentFileTransferListMkdirUploadDownloadAndGuards(t *testing.T) {
	ag := NewAgent(config.DefaultAgentConfig(), "", "1.0.0", &mockPlatform{})
	root := t.TempDir()

	callRPC := func(req protocol.FileTransferRequest, extraWrite []byte) (protocol.FileTransferResponse, []byte) {
		c1, c2 := net.Pipe()
		go ag.handleFileTransferStream(context.Background(), c2)
		env, _ := protocol.NewEnvelope("FILE_REQ", "", req)
		_ = protocol.WriteFrame(c1, env)
		if len(extraWrite) > 0 {
			go func() {
				_, _ = c1.Write(extraWrite)
			}()
		}
		respEnv, err := protocol.ReadFrame(c1)
		if err != nil {
			t.Fatalf("ReadFrame response: %v", err)
		}
		var resp protocol.FileTransferResponse
		if err := respEnv.DecodePayload(&resp); err != nil {
			t.Fatalf("DecodePayload: %v", err)
		}
		var body []byte
		if resp.OK && req.Op == protocol.FileOpDownload && resp.Size > 0 {
			body = make([]byte, resp.Size)
			if _, err := io.ReadFull(c1, body); err != nil {
				t.Fatalf("reading download body: %v", err)
			}
		}
		_ = c1.Close()
		return resp, body
	}

	// 1. Path traversal in filename is rejected.
	resp, _ := callRPC(protocol.FileTransferRequest{
		Op:       protocol.FileOpUpload,
		DestDir:  root,
		Filename: `..\evil.exe`,
		Size:     4,
	}, []byte("test"))
	if resp.OK || resp.Code != "ERR_INVALID_FILENAME" {
		t.Fatalf("expected ERR_INVALID_FILENAME for traversal, got %+v", resp)
	}

	// 2. Mkdir creates nested folder.
	subDir := filepath.Join(root, "diag", "2026")
	resp, _ = callRPC(protocol.FileTransferRequest{Op: protocol.FileOpMkdir, Path: subDir}, nil)
	if !resp.OK {
		t.Fatalf("mkdir failed: %+v", resp)
	}

	// 3. Upload verifies SHA-256 mismatch and deletes temp artifact.
	content := []byte("endpoint-log-payload-bytes")
	sum := sha256.Sum256(content)
	goodSHA := hex.EncodeToString(sum[:])

	badResp, _ := callRPC(protocol.FileTransferRequest{
		Op:             protocol.FileOpUpload,
		DestDir:        subDir,
		Filename:       "app.log",
		Size:           int64(len(content)),
		ExpectedSHA256: strings.Repeat("0", 64),
	}, content)
	if badResp.OK || badResp.Code != "ERR_HASH_MISMATCH" {
		t.Fatalf("expected ERR_HASH_MISMATCH, got %+v", badResp)
	}

	// 4. Valid upload persists file with matching SHA-256.
	upResp, _ := callRPC(protocol.FileTransferRequest{
		Op:             protocol.FileOpUpload,
		DestDir:        subDir,
		Filename:       "app.log",
		Size:           int64(len(content)),
		ExpectedSHA256: goodSHA,
	}, content)
	if !upResp.OK || upResp.SHA256 != goodSHA || upResp.Size != int64(len(content)) {
		t.Fatalf("expected valid upload, got %+v", upResp)
	}

	// 5. List finds app.log.
	listResp, _ := callRPC(protocol.FileTransferRequest{Op: protocol.FileOpList, Path: subDir}, nil)
	if !listResp.OK || len(listResp.Entries) != 1 || listResp.Entries[0].Name != "app.log" {
		t.Fatalf("unexpected directory listing: %+v", listResp)
	}

	// 6. Download returns exact bytes & matching SHA-256.
	dnResp, dnBytes := callRPC(protocol.FileTransferRequest{
		Op:       protocol.FileOpDownload,
		Path:     filepath.Join(subDir, "app.log"),
		MaxBytes: 1 << 20,
	}, nil)
	if !dnResp.OK || dnResp.SHA256 != goodSHA || !bytes.Equal(dnBytes, content) {
		t.Fatalf("unexpected download: resp=%+v bytes=%q", dnResp, string(dnBytes))
	}

	// 7. RunFileWorker executes a complete list RPC over plain io.Reader / io.Writer.
	var inBuf, outBuf bytes.Buffer
	wEnv, _ := protocol.NewEnvelope("FILE_REQ", "", protocol.FileTransferRequest{
		Op:   protocol.FileOpList,
		Path: subDir,
	})
	_ = protocol.WriteFrame(&inBuf, wEnv)
	if code := RunFileWorker(&inBuf, &outBuf); code != 0 {
		t.Fatalf("RunFileWorker exited with code %d", code)
	}
	wRespEnv, err := protocol.ReadFrame(&outBuf)
	if err != nil {
		t.Fatalf("ReadFrame worker output: %v", err)
	}
	var wResp protocol.FileTransferResponse
	if err := wRespEnv.DecodePayload(&wResp); err != nil || !wResp.OK || len(wResp.Entries) != 1 || wResp.Entries[0].Name != "app.log" {
		t.Fatalf("unexpected RunFileWorker response: %+v err=%v", wResp, err)
	}

	// Ensure no unreferenced imports.
	_ = json.Marshal
	_ = os.ErrNotExist
	_ = time.Second
}
