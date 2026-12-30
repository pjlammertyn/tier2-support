package console

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"tier2-support/internal/protocol"
)

var thumbprintHexRe = regexp.MustCompile(`^(?:[0-9A-F]{40}|[0-9A-F]{64})$`)

// ReleaseManager handles signed binary uploads, canary/stable promotion, and mTLS agent downloads.
type ReleaseManager struct {
	releasesDir string
	store       *Store
	hub         *Hub
}

// NewReleaseManager constructs a ReleaseManager backed by releasesDir.
func NewReleaseManager(releasesDir string, store *Store, hub *Hub) (*ReleaseManager, error) {
	if releasesDir != "" {
		if err := os.MkdirAll(filepath.Clean(releasesDir), 0o750); err != nil {
			return nil, fmt.Errorf("creating releases_dir %q: %w", releasesDir, err)
		}
	}
	return &ReleaseManager{
		releasesDir: filepath.Clean(releasesDir),
		store:       store,
		hub:         hub,
	}, nil
}

// HandleUpload processes POST /api/releases (admin only).
func (rm *ReleaseManager) HandleUpload(w http.ResponseWriter, r *http.Request) {
	id, ok := IdentityFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 256<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_MULTIPART", "invalid multipart upload")
		return
	}

	component := strings.TrimSpace(r.FormValue("component"))
	if component != "tier2-agent" && component != "tailremote" {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_COMPONENT", "component must be tier2-agent or tailremote")
		return
	}
	version := sanitizeVersion(r.FormValue("version"))
	if version == "" {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_VERSION", "invalid version")
		return
	}
	channel := strings.TrimSpace(r.FormValue("channel"))
	if channel == "" {
		channel = "canary"
	}
	if channel != "canary" && channel != "stable" {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_CHANNEL", "channel must be canary or stable")
		return
	}
	thumbprint := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(r.FormValue("signer_thumbprint")), ":", ""))
	if !thumbprintHexRe.MatchString(thumbprint) {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_THUMBPRINT", "signer_thumbprint must be a 40-char SHA-1 or 64-char SHA-256 hex digest")
		return
	}
	isTarget := r.FormValue("is_target") == "true" || r.FormValue("is_target") == "1"

	file, _, err := r.FormFile("binary")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_MISSING_BINARY", "binary file field is required")
		return
	}
	defer func() { _ = file.Close() }()

	releaseID := protocol.NewUUID()
	fileName := fmt.Sprintf("%s-%s-%s.exe", component, version, releaseID)
	destPath := filepath.Join(rm.releasesDir, fileName)

	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DISK_WRITE", "failed to store release binary")
		return
	}

	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(out, hasher), file)
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil || written == 0 {
		_ = os.Remove(destPath)
		writeJSONError(w, http.StatusInternalServerError, "ERR_DISK_WRITE", "failed saving release binary")
		return
	}
	digest := hex.EncodeToString(hasher.Sum(nil))

	tx, err := rm.store.db.BeginTx(r.Context(), nil)
	if err != nil {
		_ = os.Remove(destPath)
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed starting release transaction")
		return
	}
	defer func() { _ = tx.Rollback() }()

	if isTarget {
		if _, err := tx.ExecContext(r.Context(), "UPDATE releases SET is_target = 0 WHERE component = ? AND channel = ?", component, channel); err != nil {
			_ = os.Remove(destPath)
			writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed updating target release")
			return
		}
	}

	_, err = tx.ExecContext(r.Context(), `
		INSERT INTO releases (
			id, component, version, channel, sha256, signer_thumbprint, file_path, file_size_bytes, is_target, uploaded_by
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		releaseID, component, version, channel, digest, thumbprint, destPath, written, boolToInt(isTarget), id.Subject,
	)
	if err != nil {
		_ = os.Remove(destPath)
		writeJSONError(w, http.StatusConflict, "ERR_RELEASE_EXISTS", "failed to record release (duplicate component/version)")
		return
	}
	if err := tx.Commit(); err != nil {
		_ = os.Remove(destPath)
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed committing release record")
		return
	}

	_, _ = rm.store.AppendAudit(r.Context(), id.Subject, id.Role, "RELEASE_PUBLISHED", "", "", map[string]any{
		"release_id":        releaseID,
		"component":         component,
		"version":           version,
		"channel":           channel,
		"sha256":            digest,
		"signer_thumbprint": thumbprint,
		"is_target":         isTarget,
	})

	rel, err := rm.GetRelease(r.Context(), releaseID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed to reload release")
		return
	}
	rm.hub.BroadcastUI("RELEASE_UPDATED", rel)
	writeJSON(w, http.StatusCreated, rel)
}

// Promote promotes a release to channel='stable' and is_target=1.
func (rm *ReleaseManager) Promote(ctx context.Context, releaseID string, actor *Identity) (Release, error) {
	rel, err := rm.GetRelease(ctx, releaseID)
	if err != nil {
		return Release{}, err
	}
	tx, err := rm.store.db.BeginTx(ctx, nil)
	if err != nil {
		return Release{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, "UPDATE releases SET is_target = 0 WHERE component = ? AND channel = 'stable'", rel.Component); err != nil {
		return Release{}, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE releases SET channel = 'stable', is_target = 1 WHERE id = ?", releaseID); err != nil {
		return Release{}, err
	}
	if err := tx.Commit(); err != nil {
		return Release{}, err
	}

	_, _ = rm.store.AppendAudit(ctx, actor.Subject, actor.Role, "RELEASE_PROMOTED", "", "", map[string]any{
		"release_id": releaseID,
		"component":  rel.Component,
		"version":    rel.Version,
	})
	updated, err := rm.GetRelease(ctx, releaseID)
	if err == nil {
		rm.hub.BroadcastUI("RELEASE_UPDATED", updated)
	}
	return updated, err
}

// HandleAgentDownload serves GET /api/releases/{id}/binary strictly to mTLS-authenticated agents.
func (rm *ReleaseManager) HandleAgentDownload(w http.ResponseWriter, r *http.Request, releaseID string) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		writeJSONError(w, http.StatusUnauthorized, "ERR_MTLS_REQUIRED", "agent mTLS certificate required")
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	fp := hex.EncodeToString(sum[:])
	machine, err := rm.store.GetMachineByCertFingerprint(r.Context(), fp)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "ERR_UNKNOWN_AGENT", "unknown agent certificate")
		return
	}
	if machine.ApprovalStatus != "approved" {
		_, _ = rm.store.AppendAudit(r.Context(), machine.Hostname, "agent", "AUTH_FAIL", machine.ID, "", map[string]string{
			"reason":          "release_download_unapproved_or_revoked",
			"approval_status": machine.ApprovalStatus,
		})
		writeJSONError(w, http.StatusForbidden, "ERR_DEVICE_NOT_APPROVED", "device is not approved to download releases")
		return
	}

	rel, err := rm.GetRelease(r.Context(), releaseID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "release not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed reading release")
		return
	}

	f, err := os.Open(rel.FilePath)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "ERR_FILE_MISSING", "release binary missing on disk")
		return
	}
	defer func() { _ = f.Close() }()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Checksum-Sha256", rel.SHA256)
	w.Header().Set("X-Signer-Thumbprint", rel.SignerThumbprint)
	w.Header().Set("Content-Length", strconv.FormatInt(rel.FileSizeBytes, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

// DispatchUpdate sends DEPLOY_UPDATE for a releaseID to machineID.
func (rm *ReleaseManager) DispatchUpdate(ctx context.Context, machineID, releaseID string, actor *Identity) error {
	rel, err := rm.GetRelease(ctx, releaseID)
	if err != nil {
		return err
	}
	cmd := protocol.DeployUpdateCommand{
		ReleaseID:        rel.ID,
		Component:        rel.Component,
		Version:          rel.Version,
		SHA256:           rel.SHA256,
		SignerThumbprint: rel.SignerThumbprint,
		DownloadPath:     "/api/releases/" + rel.ID + "/binary",
	}
	if err := rm.hub.SendCommand(machineID, protocol.MsgDeployUpdate, "", cmd); err != nil {
		return err
	}
	_, _ = rm.store.AppendAudit(ctx, actor.Subject, actor.Role, "UPDATE_DISPATCHED", machineID, "", map[string]any{
		"release_id": rel.ID,
		"component":  rel.Component,
		"version":    rel.Version,
	})
	return nil
}

// CheckAutoUpdate evaluates target releases on heartbeat for idle auto_update machines.
func (rm *ReleaseManager) CheckAutoUpdate(ctx context.Context, machineID string, ev protocol.HeartbeatEvent) {
	if ev.ActiveSessionID != "" || ev.TailRemoteRunning {
		return
	}
	machine, err := rm.store.GetMachine(ctx, machineID)
	if err != nil || !machine.AutoUpdate || machine.ApprovalStatus != "approved" {
		return
	}
	for _, pair := range []struct {
		component string
		current   string
	}{
		{"tier2-agent", ev.AgentVersion},
		{"tailremote", ev.TailRemoteVersion},
	} {
		if pair.current == "" {
			continue
		}
		var relID, version, digest, thumb string
		err := rm.store.db.QueryRowContext(ctx, `
			SELECT id, version, sha256, signer_thumbprint
			FROM releases
			WHERE component = ? AND channel = ? AND is_target = 1
			ORDER BY created_at DESC LIMIT 1`,
			pair.component, machine.UpdateChannel,
		).Scan(&relID, &version, &digest, &thumb)
		if err == nil && version != "" && version != pair.current {
			_ = rm.hub.SendCommand(machineID, protocol.MsgDeployUpdate, "", protocol.DeployUpdateCommand{
				ReleaseID:        relID,
				Component:        pair.component,
				Version:          version,
				SHA256:           digest,
				SignerThumbprint: thumb,
				DownloadPath:     "/api/releases/" + relID + "/binary",
			})
			return
		}
	}
}

// GetRelease fetches one release record.
func (rm *ReleaseManager) GetRelease(ctx context.Context, releaseID string) (Release, error) {
	var rel Release
	var isTarget int
	err := rm.store.db.QueryRowContext(ctx, `
		SELECT id, component, version, channel, sha256, signer_thumbprint, file_path, file_size_bytes, is_target, uploaded_by, created_at
		FROM releases WHERE id = ?`, releaseID).Scan(
		&rel.ID, &rel.Component, &rel.Version, &rel.Channel, &rel.SHA256, &rel.SignerThumbprint,
		&rel.FilePath, &rel.FileSizeBytes, &isTarget, &rel.UploadedBy, &rel.CreatedAt,
	)
	if err != nil {
		return Release{}, err
	}
	rel.IsTarget = isTarget != 0
	return rel, nil
}

// ListReleases returns all uploaded releases ordered newest first.
func (rm *ReleaseManager) ListReleases(ctx context.Context) ([]Release, error) {
	rows, err := rm.store.db.QueryContext(ctx, `
		SELECT id, component, version, channel, sha256, signer_thumbprint, file_path, file_size_bytes, is_target, uploaded_by, created_at
		FROM releases ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Release, 0)
	for rows.Next() {
		var rel Release
		var isTarget int
		if err := rows.Scan(&rel.ID, &rel.Component, &rel.Version, &rel.Channel, &rel.SHA256, &rel.SignerThumbprint,
			&rel.FilePath, &rel.FileSizeBytes, &isTarget, &rel.UploadedBy, &rel.CreatedAt); err != nil {
			return nil, err
		}
		rel.IsTarget = isTarget != 0
		out = append(out, rel)
	}
	return out, rows.Err()
}

func sanitizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 64 {
		return ""
	}
	for _, r := range v {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_') {
			return ""
		}
	}
	return v
}
