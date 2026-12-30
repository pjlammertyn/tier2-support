package console

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := OpenStore(dbPath, nil)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestAuditHashChainAndTamperDetection(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if _, err := store.AppendAudit(ctx, "tech1", RoleTechnician, "SESSION_STARTED", "", "INC-101", map[string]string{"mode": "attended"}); err != nil {
		t.Fatalf("AppendAudit 1: %v", err)
	}
	if _, err := store.AppendAudit(ctx, "admin1", RoleAdmin, "UNATTENDED_POLICY_UPDATED", "", "", map[string]bool{"predefined": true}); err != nil {
		t.Fatalf("AppendAudit 2: %v", err)
	}
	if _, err := store.AppendAudit(ctx, "system", "system", "EMERGENCY_KILL", "", "", map[string]int{"killed": 1}); err != nil {
		t.Fatalf("AppendAudit 3: %v", err)
	}

	res, err := store.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if !res.Valid || res.VerifiedRows != 3 {
		t.Fatalf("expected valid chain with 3 rows, got %+v", res)
	}

	// Direct UPDATE and DELETE must be blocked by SQLite immutability triggers.
	if _, err := store.db.ExecContext(ctx, "UPDATE audit_logs SET metadata_json = '{\"tampered\":true}' WHERE id = 2"); err == nil {
		t.Fatal("expected SQLite immutability trigger to reject UPDATE on audit_logs")
	}
	if _, err := store.db.ExecContext(ctx, "DELETE FROM audit_logs WHERE id = 2"); err == nil {
		t.Fatal("expected SQLite immutability trigger to reject DELETE on audit_logs")
	}

	// Drop update trigger to simulate offline DB tampering and verify chain breaks at row 2.
	if _, err := store.db.ExecContext(ctx, "DROP TRIGGER trg_audit_logs_no_update"); err != nil {
		t.Fatalf("dropping trigger for tamper simulation: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE audit_logs SET metadata_json = '{\"tampered\":true}' WHERE id = 2"); err != nil {
		t.Fatalf("tampering audit_logs: %v", err)
	}
	tamperedRes, err := store.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatalf("VerifyAuditChain after tamper: %v", err)
	}
	if tamperedRes.Valid || tamperedRes.FirstBrokenID != 2 {
		t.Fatalf("expected broken chain at row 2, got %+v", tamperedRes)
	}
}

func TestAuditV2CoversRoleAndTicketAndDuplicateHardwareUUID(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if _, err := store.AppendAudit(ctx, "tech1", RoleTechnician, "SESSION_STARTED", "m-1", "INC-42", map[string]string{"ok": "1"}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, "DROP TRIGGER trg_audit_logs_no_update"); err != nil {
		t.Fatalf("dropping trigger for tamper simulation: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE audit_logs SET ticket_ref = 'INC-999' WHERE id = 1"); err != nil {
		t.Fatalf("tampering ticket_ref: %v", err)
	}
	if res, err := store.VerifyAuditChain(ctx); err != nil || res.Valid || res.FirstBrokenID != 1 {
		t.Fatalf("expected ticket_ref tamper detection, got res=%+v err=%v", res, err)
	}

	m1 := Machine{ID: "m-1", HardwareUUID: "hw-uuid-dup", Hostname: "PC-1", ApprovalStatus: "approved"}
	if _, err := store.UpsertEnrolledMachine(ctx, m1); err != nil {
		t.Fatalf("UpsertEnrolledMachine 1: %v", err)
	}
	m2 := Machine{ID: "m-2", HardwareUUID: "hw-uuid-dup", Hostname: "PC-2", ApprovalStatus: "pending"}
	if _, err := store.UpsertEnrolledMachine(ctx, m2); err != ErrMachineAlreadyEnrolled {
		t.Fatalf("expected ErrMachineAlreadyEnrolled, got %v", err)
	}
}

func TestEncryptedOnlineBackup(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	_, err := store.AppendAudit(ctx, "admin1", RoleAdmin, "RELEASE_PUBLISHED", "", "", map[string]string{"v": "1.0.0"})
	if err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}

	keyBytes := make([]byte, 32)
	for i := range keyBytes {
		keyBytes[i] = byte(i + 1)
	}
	keyHex := hex.EncodeToString(keyBytes)
	t.Setenv("TIER2_TEST_BACKUP_KEY", keyHex)

	backupDir := filepath.Join(t.TempDir(), "backups")
	outPath, err := store.RunBackup(ctx, backupDir, "TIER2_TEST_BACKUP_KEY", 7)
	if err != nil {
		t.Fatalf("RunBackup: %v", err)
	}
	if !strings.HasSuffix(outPath, ".enc") {
		t.Fatalf("expected encrypted .enc backup file, got %q", outPath)
	}

	encData, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("reading encrypted backup: %v", err)
	}
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	nonceSize := gcm.NonceSize()
	plain, err := gcm.Open(nil, encData[:nonceSize], encData[nonceSize:], nil)
	if err != nil {
		t.Fatalf("decrypting backup failed: %v", err)
	}
	if !strings.HasPrefix(string(plain), "SQLite format 3") {
		t.Fatalf("decrypted backup is not a SQLite database")
	}
}

func TestQueryAuditLogsFilterSortAndPagination(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	seed := []struct {
		actor  string
		role   string
		action string
		ticket string
		meta   map[string]string
		ts     string
	}{
		{"bravo", RoleTechnician, "SESSION_STARTED", "INC-10", map[string]string{"hostname": "PC-01"}, "2026-12-10T10:00:00Z"},
		{"alpha", RoleAdmin, "EMERGENCY_KILL", "INC-11", map[string]string{"reason": "drill"}, "2026-12-11T12:00:00Z"},
		{"charlie", RoleTechnician, "FILE_UPLOAD", "INC-12", map[string]string{"filename": "diag.zip"}, "2026-12-12T14:00:00Z"},
		{"alpha", RoleAdmin, "UNATTENDED_GRANT_APPROVED", "INC-13", map[string]string{"hostname": "PC-02"}, "2026-12-13T16:00:00Z"},
		{"bravo", RoleTechnician, "SESSION_STARTED", "INC-14", map[string]string{"hostname": "PC-03"}, "2026-12-14T18:00:00.250Z"},
	}
	if _, err := store.db.ExecContext(ctx, "DROP TRIGGER trg_audit_logs_no_update"); err != nil {
		t.Fatalf("dropping trigger for timestamp fixture: %v", err)
	}
	for i, s := range seed {
		entry, err := store.AppendAudit(ctx, s.actor, s.role, s.action, "", s.ticket, s.meta)
		if err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
		if _, err := store.db.ExecContext(ctx, "UPDATE audit_logs SET timestamp = ? WHERE id = ?", s.ts, entry.ID); err != nil {
			t.Fatalf("update timestamp %d: %v", i, err)
		}
	}

	// Default sort (timestamp desc) + page_size=10 clamps minimum and returns all 5 rows + full facets.
	p1, err := store.QueryAuditLogs(ctx, AuditLogQuery{Page: 1, PageSize: 2})
	if err != nil {
		t.Fatalf("QueryAuditLogs default: %v", err)
	}
	if p1.PageSize != 10 || p1.Total != 5 || p1.TotalPages != 1 || len(p1.Items) != 5 {
		t.Fatalf("unexpected page1 metadata: total=%d pages=%d size=%d items=%d", p1.Total, p1.TotalPages, p1.PageSize, len(p1.Items))
	}
	if p1.Items[0].ActorID != "bravo" || p1.Items[0].TicketRef != "INC-14" {
		t.Fatalf("expected newest timestamp first, got %+v", p1.Items[0])
	}
	if len(p1.Actors) != 3 || p1.Actors[0] != "alpha" || p1.Actors[2] != "charlie" {
		t.Fatalf("unexpected actor facets: %v", p1.Actors)
	}
	if len(p1.Actions) != 4 {
		t.Fatalf("unexpected action facets: %v", p1.Actions)
	}

	// Filter by actor + sort by action asc.
	actorPage, err := store.QueryAuditLogs(ctx, AuditLogQuery{
		Actor:   "alpha",
		SortBy:  "action",
		SortDir: "asc",
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs actor filter: %v", err)
	}
	if actorPage.Total != 2 || actorPage.Items[0].Action != "EMERGENCY_KILL" || actorPage.Items[1].Action != "UNATTENDED_GRANT_APPROVED" {
		t.Fatalf("unexpected actor-filtered items: %+v", actorPage.Items)
	}
	// Facets remain fleet-wide even while filtered so dropdowns stay populated.
	if len(actorPage.Actors) != 3 || len(actorPage.Actions) != 4 {
		t.Fatalf("expected full facets while filtered, got actors=%v actions=%v", actorPage.Actors, actorPage.Actions)
	}

	// Filter by action + search text + time range.
	fromTS := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	toTS := "2026-12-13"
	ranged, err := store.QueryAuditLogs(ctx, AuditLogQuery{
		From:   fromTS,
		To:     toTS,
		Search: "diag.zip",
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs ranged search: %v", err)
	}
	if ranged.Total != 1 || ranged.Items[0].Action != "FILE_UPLOAD" {
		t.Fatalf("expected 1 FILE_UPLOAD hit in date/search filter, got %+v", ranged)
	}

	// Pagination across >10 rows.
	for i := 0; i < 12; i++ {
		if _, err := store.AppendAudit(ctx, "pager", RoleAdmin, "POLICY_UPDATED", "", "", nil); err != nil {
			t.Fatalf("AppendAudit extra %d: %v", i, err)
		}
	}
	page2, err := store.QueryAuditLogs(ctx, AuditLogQuery{
		Actor:    "pager",
		Page:     2,
		PageSize: 10,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs page 2: %v", err)
	}
	if page2.Total != 12 || page2.TotalPages != 2 || page2.Page != 2 || len(page2.Items) != 2 {
		t.Fatalf("expected 2 items on page 2 of 12, got total=%d pages=%d page=%d items=%d", page2.Total, page2.TotalPages, page2.Page, len(page2.Items))
	}
}
