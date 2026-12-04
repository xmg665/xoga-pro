package logger

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

func TestControlCharSanitizationPreventsLogForgeryAndANSIInjection(t *testing.T) {
	var out bytes.Buffer
	lg := New(&out, LevelDebug)

	payload := "evil.example.com\n2099-01-01 00:00:00 [INFO] forged\r\x1b[31mRED\x00\x07\x7f\tTabbed中文"
	lg.Warnf("sni=%s", payload)

	got := out.String()
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected strictly 1 log line, got %d lines: %q", len(lines), got)
	}
	line := lines[0]
	for i := 0; i < len(line); i++ {
		b := line[i]
		if (b < 0x20 && b != '\t') || b == 0x7f {
			t.Fatalf("raw control byte 0x%02x leaked at index %d in %q", b, i, line)
		}
	}
	for _, wantSub := range []string{
		"[WARN] sni=evil.example.com\\n2099-01-01 00:00:00 [INFO] forged\\r\\x1b[31mRED\\x00\\x07\\x7f\tTabbed中文",
	} {
		if !strings.Contains(line, wantSub) {
			t.Fatalf("log line %q missing expected sanitized substring %q", line, wantSub)
		}
	}

	// Trailing newline in format string itself should still produce a single clean line.
	out.Reset()
	lg.Infof("clean trailing newline\n")
	if got2 := out.String(); !strings.HasSuffix(got2, "clean trailing newline\n") || strings.Contains(got2, `\n`) {
		t.Fatalf("unexpected format trailing newline handling: %q", got2)
	}
}

func TestBufferCapacityCapAndConcurrency(t *testing.T) {
	var out bytes.Buffer
	lg := New(&out, LevelInfo)

	huge := strings.Repeat("A", 32*1024)
	lg.Infof("big=%s", huge)

	if cap(lg.buf) > maxRetainedBufCap {
		t.Fatalf("oversized buffer retained: cap=%d > %d", cap(lg.buf), maxRetainedBufCap)
	}

	// Subsequent normal log calls must work cleanly after buffer reset.
	out.Reset()
	lg.Infof("small=%d", 42)
	if !strings.Contains(out.String(), "[INFO] small=42\n") {
		t.Fatalf("unexpected subsequent log output: %q", out.String())
	}
	if cap(lg.buf) > maxRetainedBufCap {
		t.Fatalf("unexpected buffer cap after small log: %d", cap(lg.buf))
	}

	// Verify concurrent logging with -race
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				if i%10 == 0 {
					lg.Infof("worker=%d big=%s", id, strings.Repeat("B", 12*1024))
				} else {
					lg.Infof("worker=%d msg=hello\nworld\x1b[0m", id)
				}
			}
		}(g)
	}
	wg.Wait()
}
