package console

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const defaultLogBufferCapacity = 500

// LogRecord represents a single normalized console or endpoint agent log entry stored for live UI streaming.
type LogRecord struct {
	ID        uint64         `json:"id"`
	Timestamp time.Time      `json:"timestamp"`
	Origin    string         `json:"origin"` // "console" or "agent"
	MachineID string         `json:"machine_id,omitempty"`
	Hostname  string         `json:"hostname,omitempty"`
	Level     string         `json:"level"`
	Message   string         `json:"message"`
	Source    string         `json:"source,omitempty"`
	Attrs     map[string]any `json:"attrs,omitempty"`
}

// LogBroker stores a bounded ring buffer of recent Console and Agent log records and notifies a live subscriber.
type LogBroker struct {
	capacity int

	mu      sync.Mutex
	entries []LogRecord
	nextID  uint64
	onEntry func(LogRecord)
}

// NewLogBroker initializes a thread-safe LogBroker with the given ring buffer capacity.
func NewLogBroker(capacity int) *LogBroker {
	if capacity <= 0 {
		capacity = defaultLogBufferCapacity
	}
	return &LogBroker{
		capacity: capacity,
		entries:  make([]LogRecord, 0, capacity),
	}
}

// SetOnEntry registers a callback invoked after each appended log record (outside the broker lock).
func (b *LogBroker) SetOnEntry(fn func(LogRecord)) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.onEntry = fn
	b.mu.Unlock()
}

// Append normalizes, redacts, assigns a monotonic ID, stores rec in the ring buffer, and notifies the live subscriber.
func (b *LogBroker) Append(rec LogRecord) LogRecord {
	if b == nil {
		return rec
	}
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	} else {
		rec.Timestamp = rec.Timestamp.UTC()
	}
	lvl := strings.ToUpper(strings.TrimSpace(rec.Level))
	if lvl == "" {
		lvl = "INFO"
	}
	rec.Level = lvl
	if rec.Origin == "" {
		rec.Origin = "console"
	}
	rec.Attrs = sanitizeLogAttrs(rec.Attrs)

	b.mu.Lock()
	b.nextID++
	rec.ID = b.nextID
	b.entries = append(b.entries, rec)
	if len(b.entries) > b.capacity {
		excess := len(b.entries) - b.capacity
		copy(b.entries, b.entries[excess:])
		b.entries = b.entries[:b.capacity]
	}
	cb := b.onEntry
	b.mu.Unlock()

	if cb != nil {
		cb(rec)
	}
	return rec
}

// Snapshot returns buffered log entries ordered newest-first (highest ID first).
func (b *LogBroker) Snapshot() []LogRecord {
	if b == nil {
		return []LogRecord{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]LogRecord, len(b.entries))
	for i := range b.entries {
		out[i] = b.entries[len(b.entries)-1-i]
	}
	return out
}

// ConsoleLogHandler wraps an underlying slog.Handler to mirror console log records into a LogBroker.
type ConsoleLogHandler struct {
	next     slog.Handler
	broker   *LogBroker
	groups   []string
	preAttrs []slog.Attr
}

// NewConsoleLogHandler returns a slog.Handler that writes to next and mirrors every handled record into broker.
func NewConsoleLogHandler(next slog.Handler, broker *LogBroker) slog.Handler {
	return &ConsoleLogHandler{
		next:   next,
		broker: broker,
	}
}

func (h *ConsoleLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	if h.next == nil {
		return true
	}
	return h.next.Enabled(ctx, level)
}

func (h *ConsoleLogHandler) Handle(ctx context.Context, r slog.Record) error {
	var err error
	if h.next != nil {
		err = h.next.Handle(ctx, r)
	}
	if h.broker == nil {
		return err
	}

	attrs := make(map[string]any)
	prefix := strings.Join(h.groups, ".")
	for _, a := range h.preAttrs {
		collectSlogAttr(attrs, prefix, a)
	}
	r.Attrs(func(a slog.Attr) bool {
		collectSlogAttr(attrs, prefix, a)
		return true
	})
	if len(attrs) == 0 {
		attrs = nil
	}

	h.broker.Append(LogRecord{
		Timestamp: r.Time,
		Origin:    "console",
		Level:     r.Level.String(),
		Message:   r.Message,
		Source:    extractRecordSource(r.PC),
		Attrs:     attrs,
	})
	return err
}

func (h *ConsoleLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	var next slog.Handler
	if h.next != nil {
		next = h.next.WithAttrs(attrs)
	}
	return &ConsoleLogHandler{
		next:     next,
		broker:   h.broker,
		groups:   slices.Clone(h.groups),
		preAttrs: append(slices.Clone(h.preAttrs), attrs...),
	}
}

func (h *ConsoleLogHandler) WithGroup(name string) slog.Handler {
	var next slog.Handler
	if h.next != nil {
		next = h.next.WithGroup(name)
	}
	if name == "" {
		return &ConsoleLogHandler{
			next:     next,
			broker:   h.broker,
			groups:   slices.Clone(h.groups),
			preAttrs: slices.Clone(h.preAttrs),
		}
	}
	return &ConsoleLogHandler{
		next:     next,
		broker:   h.broker,
		groups:   append(slices.Clone(h.groups), name),
		preAttrs: slices.Clone(h.preAttrs),
	}
}

func extractRecordSource(pc uintptr) string {
	if pc == 0 {
		return ""
	}
	fs := runtime.CallersFrames([]uintptr{pc})
	f, _ := fs.Next()
	if f.File == "" {
		return ""
	}
	return fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line)
}

func collectSlogAttr(dst map[string]any, prefix string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	key := a.Key
	if prefix != "" {
		if key != "" {
			key = prefix + "." + key
		} else {
			key = prefix
		}
	}
	if a.Value.Kind() == slog.KindGroup {
		groupAttrs := a.Value.Group()
		if len(groupAttrs) == 0 {
			return
		}
		for _, ga := range groupAttrs {
			collectSlogAttr(dst, key, ga)
		}
		return
	}
	if key == "" {
		return
	}
	dst[key] = slogValueToJSON(a.Value)
}

func slogValueToJSON(v slog.Value) any {
	switch v.Kind() {
	case slog.KindString:
		return v.String()
	case slog.KindInt64:
		return v.Int64()
	case slog.KindUint64:
		return v.Uint64()
	case slog.KindFloat64:
		return v.Float64()
	case slog.KindBool:
		return v.Bool()
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time().UTC().Format(time.RFC3339Nano)
	default:
		anyVal := v.Any()
		if anyVal == nil {
			return nil
		}
		if err, ok := anyVal.(error); ok {
			return err.Error()
		}
		if str, ok := anyVal.(fmt.Stringer); ok {
			return str.String()
		}
		if _, err := json.Marshal(anyVal); err != nil {
			return fmt.Sprint(anyVal)
		}
		return anyVal
	}
}

func sanitizeLogAttrs(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSensitiveLogKey(k) {
			out[k] = "[REDACTED]"
			continue
		}
		if nested, ok := v.(map[string]any); ok {
			out[k] = sanitizeLogAttrs(nested)
			continue
		}
		out[k] = v
	}
	return out
}

func isSensitiveLogKey(key string) bool {
	lower := strings.ToLower(key)
	for _, needle := range []string{
		"token",
		"secret",
		"password",
		"hmac",
		"cookie",
		"private_key",
		"authorization",
		"ufrag",
		"ice_ufrag",
		"ice_pwd",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}
