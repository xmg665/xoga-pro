package logger

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Level int32

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
	LevelNone
)

const (
	defaultBufCap     = 512
	maxRetainedBufCap = 8192
	hexDigits         = "0123456789abcdef"
)

func ParseLevel(s string) Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return LevelDebug
	case "info", "":
		return LevelInfo
	case "warn", "warning":
		return LevelWarn
	case "error":
		return LevelError
	case "none", "off", "false", "0", "disable", "disabled":
		return LevelNone
	default:
		return LevelInfo
	}
}

func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "DEBUG"
	case LevelInfo:
		return "INFO"
	case LevelWarn:
		return "WARN"
	case LevelError:
		return "ERROR"
	default:
		return "NONE"
	}
}

// Logger is a low-allocation leveled logger designed for systemd/journald output.
type Logger struct {
	level atomic.Int32
	mu    sync.Mutex
	out   io.Writer
	buf   []byte
}

var std = New(os.Stdout, LevelInfo)

func New(out io.Writer, level Level) *Logger {
	l := &Logger{
		out: out,
		buf: make([]byte, 0, defaultBufCap),
	}
	l.level.Store(int32(level))
	return l
}

func SetLevel(level Level) { std.SetLevel(level) }
func Default() *Logger     { return std }

func (l *Logger) SetLevel(level Level) {
	l.level.Store(int32(level))
}

func (l *Logger) Enabled(level Level) bool {
	return int32(level) >= l.level.Load()
}

func needsLogSanitize(b byte) bool {
	return (b < 0x20 && b != '\t') || b == 0x7f
}

func sanitizeLogBody(buf []byte, prefixLen int) []byte {
	firstDirty := -1
	for i := prefixLen; i < len(buf); i++ {
		if needsLogSanitize(buf[i]) {
			firstDirty = i
			break
		}
	}
	if firstDirty < 0 {
		return buf
	}
	clean := make([]byte, 0, len(buf)+16)
	clean = append(clean, buf[:firstDirty]...)
	for i := firstDirty; i < len(buf); i++ {
		b := buf[i]
		switch {
		case b == '\n':
			clean = append(clean, '\\', 'n')
		case b == '\r':
			clean = append(clean, '\\', 'r')
		case needsLogSanitize(b):
			clean = append(clean, '\\', 'x', hexDigits[b>>4], hexDigits[b&0x0f])
		default:
			clean = append(clean, b)
		}
	}
	return clean
}

func (l *Logger) logf(level Level, format string, args ...any) {
	if !l.Enabled(level) {
		return
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.buf = l.buf[:0]
	l.buf = now.AppendFormat(l.buf, "2006-01-02 15:04:05 ")
	l.buf = append(l.buf, '[')
	l.buf = append(l.buf, level.String()...)
	l.buf = append(l.buf, ']', ' ')
	prefixLen := len(l.buf)
	l.buf = fmt.Appendf(l.buf, format, args...)
	if strings.HasSuffix(format, "\n") && len(l.buf) > prefixLen && l.buf[len(l.buf)-1] == '\n' {
		l.buf = l.buf[:len(l.buf)-1]
	}
	l.buf = sanitizeLogBody(l.buf, prefixLen)
	l.buf = append(l.buf, '\n')
	_, _ = l.out.Write(l.buf)
	if cap(l.buf) > maxRetainedBufCap {
		l.buf = nil
	}
}

func (l *Logger) Debugf(format string, args ...any) { l.logf(LevelDebug, format, args...) }
func (l *Logger) Infof(format string, args ...any)  { l.logf(LevelInfo, format, args...) }
func (l *Logger) Warnf(format string, args ...any)  { l.logf(LevelWarn, format, args...) }
func (l *Logger) Errorf(format string, args ...any) { l.logf(LevelError, format, args...) }

func Debugf(format string, args ...any) { std.Debugf(format, args...) }
func Infof(format string, args ...any)  { std.Infof(format, args...) }
func Warnf(format string, args ...any)  { std.Warnf(format, args...) }
func Errorf(format string, args ...any) { std.Errorf(format, args...) }
