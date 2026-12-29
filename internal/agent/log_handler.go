package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"tier2-support/internal/protocol"
)

const defaultAgentLogQueueSize = 256

// LogForwarder buffers structured agent slog records without blocking and exposes them for yamux streaming.
type LogForwarder struct {
	ch chan protocol.LogEntryEvent
}

// NewLogForwarder initializes a bounded non-blocking queue for outbound agent logs.
func NewLogForwarder(bufSize int) *LogForwarder {
	if bufSize <= 0 {
		bufSize = defaultAgentLogQueueSize
	}
	return &LogForwarder{
		ch: make(chan protocol.LogEntryEvent, bufSize),
	}
}

// Events returns the read-only stream of queued agent log events.
func (f *LogForwarder) Events() <-chan protocol.LogEntryEvent {
	if f == nil {
		return nil
	}
	return f.ch
}

// Enqueue pushes a log event without blocking; when the queue is full it drops the oldest buffered entry.
func (f *LogForwarder) Enqueue(ev protocol.LogEntryEvent) {
	if f == nil {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	ev.Level = strings.ToUpper(strings.TrimSpace(ev.Level))
	if ev.Level == "" {
		ev.Level = "INFO"
	}
	ev.Attrs = sanitizeAgentLogAttrs(ev.Attrs)

	select {
	case f.ch <- ev:
		return
	default:
	}

	// Queue full: evict oldest so recent logs are kept and slog callers never block.
	select {
	case <-f.ch:
	default:
	}
	select {
	case f.ch <- ev:
	default:
	}
}

// WrapHandler returns a slog.Handler that delegates to next and enqueues each handled record into f.
func (f *LogForwarder) WrapHandler(next slog.Handler) slog.Handler {
	return &agentLogHandler{
		next:      next,
		forwarder: f,
	}
}

type agentLogHandler struct {
	next      slog.Handler
	forwarder *LogForwarder
	groups    []string
	preAttrs  []slog.Attr
}

func (h *agentLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	if h.next == nil {
		return true
	}
	return h.next.Enabled(ctx, level)
}

func (h *agentLogHandler) Handle(ctx context.Context, r slog.Record) error {
	var err error
	if h.next != nil {
		err = h.next.Handle(ctx, r)
	}
	if h.forwarder == nil {
		return err
	}

	attrs := make(map[string]any)
	prefix := strings.Join(h.groups, ".")
	for _, a := range h.preAttrs {
		collectAgentSlogAttr(attrs, prefix, a)
	}
	r.Attrs(func(a slog.Attr) bool {
		collectAgentSlogAttr(attrs, prefix, a)
		return true
	})
	if len(attrs) == 0 {
		attrs = nil
	}

	h.forwarder.Enqueue(protocol.LogEntryEvent{
		Timestamp: r.Time,
		Level:     r.Level.String(),
		Message:   r.Message,
		Source:    extractAgentRecordSource(r.PC),
		Attrs:     attrs,
	})
	return err
}

func (h *agentLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	var next slog.Handler
	if h.next != nil {
		next = h.next.WithAttrs(attrs)
	}
	return &agentLogHandler{
		next:      next,
		forwarder: h.forwarder,
		groups:    slices.Clone(h.groups),
		preAttrs:  append(slices.Clone(h.preAttrs), attrs...),
	}
}

func (h *agentLogHandler) WithGroup(name string) slog.Handler {
	var next slog.Handler
	if h.next != nil {
		next = h.next.WithGroup(name)
	}
	if name == "" {
		return &agentLogHandler{
			next:      next,
			forwarder: h.forwarder,
			groups:    slices.Clone(h.groups),
			preAttrs:  slices.Clone(h.preAttrs),
		}
	}
	return &agentLogHandler{
		next:      next,
		forwarder: h.forwarder,
		groups:    append(slices.Clone(h.groups), name),
		preAttrs:  slices.Clone(h.preAttrs),
	}
}

func extractAgentRecordSource(pc uintptr) string {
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

func collectAgentSlogAttr(dst map[string]any, prefix string, a slog.Attr) {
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
			collectAgentSlogAttr(dst, key, ga)
		}
		return
	}
	if key == "" {
		return
	}
	dst[key] = agentSlogValueToJSON(a.Value)
}

func agentSlogValueToJSON(v slog.Value) any {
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

func sanitizeAgentLogAttrs(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSensitiveAgentLogKey(k) {
			out[k] = "[REDACTED]"
			continue
		}
		if nested, ok := v.(map[string]any); ok {
			out[k] = sanitizeAgentLogAttrs(nested)
			continue
		}
		out[k] = v
	}
	return out
}

func isSensitiveAgentLogKey(key string) bool {
	lower := strings.ToLower(key)
	for _, needle := range []string{
		"token",
		"secret",
		"password",
		"hmac",
		"cookie",
		"private_key",
		"authorization",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}
