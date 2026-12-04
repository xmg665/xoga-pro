package sniff

import (
	"encoding/binary"
	"testing"
)

func buildClientHelloHandshake(sni string, padTo int) []byte {
	ext := []byte{
		0x00, 0x00, // server_name
		0x00, byte(5 + len(sni)),
		0x00, byte(3 + len(sni)),
		0x00,
		0x00, byte(len(sni)),
	}
	ext = append(ext, sni...)
	if padTo > 0 {
		// padding extension (type 21) so the ClientHello grows beyond one small record
		pad := make([]byte, 4+padTo)
		binary.BigEndian.PutUint16(pad[0:2], 21)
		binary.BigEndian.PutUint16(pad[2:4], uint16(padTo))
		ext = append(pad, ext...) // SNI after padding -> lives in a later fragment
	}
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	var el [2]byte
	binary.BigEndian.PutUint16(el[:], uint16(len(ext)))
	body = append(body, el[:]...)
	body = append(body, ext...)
	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(hs, body...)
}

func fragmentRecords(hs []byte, size int) []byte {
	var out []byte
	for len(hs) > 0 {
		n := min(size, len(hs))
		out = append(out, 0x16, 0x03, 0x01, byte(n>>8), byte(n))
		out = append(out, hs[:n]...)
		hs = hs[n:]
	}
	return out
}

func TestSniffTLSClientHelloFragmentedRecords(t *testing.T) {
	const sni = "blocked.example.com"
	hs := buildClientHelloHandshake(sni, 600)
	for _, size := range []int{1, 3, 5, 17, 100, 512} {
		wire := fragmentRecords(hs, size)
		got, ok := SniffTLSClientHello(wire)
		if !ok || got != sni {
			t.Fatalf("fragment size %d: got %q ok=%v, want %q", size, got, ok, sni)
		}
		if res := Inspect(wire); res.Protocol != "tls" || res.Domain != sni {
			t.Fatalf("fragment size %d: Inspect=%+v", size, res)
		}
	}
}

func TestSniffTLSClientHelloRejectsNonHandshakeContinuation(t *testing.T) {
	hs := buildClientHelloHandshake("x.example.com", 600)
	wire := fragmentRecords(hs[:100], 100)
	// Next record is application data (0x17) carrying the rest -> must not be stitched in.
	wire = append(wire, 0x17, 0x03, 0x03, byte((len(hs)-100)>>8), byte(len(hs)-100))
	wire = append(wire, hs[100:]...)
	if got, ok := SniffTLSClientHello(wire); ok {
		t.Fatalf("expected no SNI from non-handshake continuation, got %q", got)
	}
}

func TestSniffTLSClientHelloSingleRecordZeroAlloc(t *testing.T) {
	wire := fragmentRecords(buildClientHelloHandshake("edge.example.com", 0), 1<<14)
	allocs := testing.AllocsPerRun(100, func() {
		if _, ok := SniffTLSClientHello(wire); !ok {
			t.Fatal("sniff failed")
		}
	})
	// host string + netip.ParseAddr error (same as before reassembly support); no reassembly copy
	if allocs > 2 {
		t.Fatalf("single-record fast path allocated %.1f times", allocs)
	}
}

func TestIsBitTorrentAnchored(t *testing.T) {
	positives := map[string][]byte{
		"handshake":  append([]byte("\x13BitTorrent protocol"), make([]byte, 48)...),
		"dht ping":   []byte("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe"),
		"dht resp":   []byte("d1:rd2:id20:abcdefghij0123456789e1:t2:aa1:y1:re"),
		"dht query":  []byte("d1:yq1:q4:ping1:t2:aae"),
		"tracker":    []byte("GET /announce?info_hash=%12%34&peer_id=x HTTP/1.1\r\nHost: t.example\r\n\r\n"),
		"scrape":     []byte("GET /scrape?info_hash=%12 HTTP/1.1\r\n\r\n"),
		"ext hshake": extHandshake("d1:md11:ut_metadatai1e6:ut_pexi2eee"),
	}
	for name, b := range positives {
		if !IsBitTorrent(b) {
			t.Errorf("%s: expected bittorrent", name)
		}
	}
	negatives := map[string][]byte{
		"http body mentions ut_pex": []byte("POST /api HTTP/1.1\r\nHost: a.example\r\n\r\n{\"doc\":\"ut_pex and ut_metadata\"}"),
		"http body dht":             []byte("POST /x HTTP/1.1\r\nHost: a\r\n\r\nd1:ad2:id20:"),
		"announce in header":        []byte("GET / HTTP/1.1\r\nReferer: http://t/announce?info_hash=1\r\n\r\n"),
		"post announce body":        []byte("POST /upload HTTP/1.1\r\n\r\n/announce?info_hash="),
	}
	for name, b := range negatives {
		if IsBitTorrent(b) {
			t.Errorf("%s: unexpected bittorrent match", name)
		}
	}
}

func extHandshake(dict string) []byte {
	b := make([]byte, 6, 6+len(dict))
	binary.BigEndian.PutUint32(b[:4], uint32(2+len(dict)))
	b[4] = 20
	b[5] = 0
	return append(b, dict...)
}
