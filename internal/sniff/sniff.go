package sniff

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
)

var (
	btMagic       = []byte("\x13BitTorrent protocol")
	dhtPingMagic  = []byte("d1:ad2:id20:")
	dhtRespMagic  = []byte("d1:rd2:id20:")
	dhtQueryMagic = []byte("d1:yq1:")
	utMetaMagic   = []byte("ut_metadata")
	utPexMagic    = []byte("ut_pex")
	announceMagic = []byte("/announce?info_hash=")
	scrapeMagic   = []byte("/scrape?info_hash=")
)

// Result contains protocol & destination metadata inspected from initial payload bytes.
type Result struct {
	Protocol string // "tls", "http", "bittorrent", ""
	Domain   string
}

// Inspect inspects initial client payload bytes without mutating or copying the slice.
func Inspect(b []byte) Result {
	if len(b) == 0 {
		return Result{}
	}
	if IsBitTorrent(b) {
		return Result{Protocol: "bittorrent"}
	}
	if sni, ok := SniffTLSClientHello(b); ok {
		return Result{Protocol: "tls", Domain: sni}
	}
	if host, ok := SniffHTTPHost(b); ok {
		return Result{Protocol: "http", Domain: host}
	}
	return Result{}
}

// IsBitTorrent performs fast zero-allocation signature checks for BitTorrent TCP, DHT, and Trackers.
// Every signature is anchored to the message structure it belongs to (instead of matching anywhere
// in the payload) so ordinary HTTP bodies / JSON / file uploads that merely mention e.g. "ut_pex" or
// "/announce?info_hash=" are not misclassified as BitTorrent.
func IsBitTorrent(b []byte) bool {
	if len(b) >= 20 && bytes.Equal(b[:20], btMagic) {
		return true
	}
	// DHT KRPC messages are bencoded dictionaries: the payload itself starts with "d1:".
	if bytes.HasPrefix(b, dhtPingMagic) || bytes.HasPrefix(b, dhtRespMagic) {
		return true
	}
	if bytes.HasPrefix(b, []byte("d1:")) && bytes.Contains(b, dhtQueryMagic) {
		return true
	}
	// BEP 10 extension handshake: <len:4><msg_id=20><ext_id=0><bencoded dict with "m" containing ut_*>.
	if len(b) >= 7 && b[4] == 20 && b[5] == 0 && b[6] == 'd' {
		msgLen := int(binary.BigEndian.Uint32(b[:4]))
		end := 4 + msgLen
		if msgLen >= 2 && end > 6 {
			if end > len(b) {
				end = len(b)
			}
			dict := b[6:end]
			if bytes.Contains(dict, utMetaMagic) || bytes.Contains(dict, utPexMagic) {
				return true
			}
		}
	}
	// HTTP tracker: the announce/scrape path must appear in the request-line of a GET request.
	if bytes.HasPrefix(b, []byte("GET ")) {
		line := b
		if nl := bytes.IndexByte(b, '\n'); nl >= 0 {
			line = b[:nl]
		}
		if bytes.Contains(line, announceMagic) || bytes.Contains(line, scrapeMagic) {
			return true
		}
	}
	return false
}

// maxClientHelloSize bounds how many handshake bytes are reassembled across TLS records.
// Real ClientHellos (including post-quantum key shares) are well below this.
const maxClientHelloSize = 64 * 1024

// maxTLSRecordLen is the largest legal TLSPlaintext fragment (2^14) plus slack for
// non-conforming but widely tolerated stacks.
const maxTLSRecordLen = 16384 + 2048

// ClientHelloIncomplete reports whether b starts with one or more valid TLS Handshake (0x16 0x03)
// records (or a partial handshake record header) whose accumulated ClientHello handshake message
// has not yet arrived in full (< 4 bytes or < 4 + uint24(hs[1:4]) total bytes).
func ClientHelloIncomplete(b []byte) bool {
	if len(b) == 0 || b[0] != 0x16 {
		return false
	}
	if len(b) < 5 {
		return len(b) < 2 || b[1] == 0x03
	}

	var hsHdr [4]byte
	hsHdrLen := 0
	hsLen := 0
	pos := 0

	for pos < len(b) {
		if b[pos] != 0x16 {
			return false
		}
		if pos+1 < len(b) && b[pos+1] != 0x03 {
			return false
		}
		if pos+5 > len(b) {
			return true
		}
		recLen := int(binary.BigEndian.Uint16(b[pos+3 : pos+5]))
		if recLen == 0 || recLen > maxTLSRecordLen {
			return false
		}
		avail := len(b) - (pos + 5)
		take := recLen
		if take > avail {
			take = avail
		}
		chunk := b[pos+5 : pos+5+take]
		if hsHdrLen < 4 && len(chunk) > 0 {
			n := copy(hsHdr[hsHdrLen:4], chunk)
			hsHdrLen += n
			if hsHdr[0] != 0x01 {
				return false
			}
		}
		hsLen += len(chunk)
		if hsHdrLen == 4 {
			msgLen := int(hsHdr[1])<<16 | int(hsHdr[2])<<8 | int(hsHdr[3])
			if msgLen > maxClientHelloSize-4 {
				return false
			}
			if hsLen >= 4+msgLen {
				return false
			}
		}
		if hsLen >= maxClientHelloSize {
			return false
		}
		if avail < recLen {
			return true
		}
		pos += 5 + recLen
	}
	return true
}

// clientHelloHandshake returns the ClientHello handshake message (starting at the 4-byte
// handshake header) carried by one or more consecutive TLS handshake records in b.
// ClientHellos fragmented across several records (e.g. Xray "fragment" / anti-SNI-filtering
// tricks) are reassembled up to maxClientHelloSize. The fast path (whole ClientHello inside
// the first record) is zero-copy. A truncated trailing record is tolerated: whatever bytes
// are present are returned so best-effort parsing still works on short peeks.
func clientHelloHandshake(b []byte) ([]byte, bool) {
	if len(b) < 5 || b[0] != 0x16 || b[1] != 0x03 {
		return nil, false
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	if recLen == 0 || recLen > maxTLSRecordLen {
		return nil, false
	}
	end := 5 + recLen
	if end > len(b) {
		end = len(b)
	}
	first := b[5:end]
	if len(first) > 0 && first[0] != 0x01 {
		return nil, false
	}
	if len(first) >= 4 {
		need := 4 + (int(first[1])<<16 | int(first[2])<<8 | int(first[3]))
		if need <= len(first) {
			return first[:need], true
		}
		if end == len(b) {
			// Single (possibly truncated) record: nothing more to reassemble.
			return first, true
		}
	}

	// Slow path: concatenate the payloads of consecutive handshake records.
	hs := make([]byte, 0, min(len(b), maxClientHelloSize))
	pos := 0
	for pos+5 <= len(b) && b[pos] == 0x16 && b[pos+1] == 0x03 {
		rl := int(binary.BigEndian.Uint16(b[pos+3 : pos+5]))
		if rl == 0 || rl > maxTLSRecordLen {
			break
		}
		e := pos + 5 + rl
		if e > len(b) {
			e = len(b)
		}
		chunk := b[pos+5 : e]
		if len(hs)+len(chunk) > maxClientHelloSize {
			chunk = chunk[:maxClientHelloSize-len(hs)]
		}
		hs = append(hs, chunk...)
		if len(hs) >= 1 && hs[0] != 0x01 {
			return nil, false
		}
		if len(hs) >= 4 {
			need := 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
			if need <= len(hs) {
				return hs[:need], true
			}
		}
		if len(hs) >= maxClientHelloSize {
			break
		}
		pos = e
	}
	return hs, len(hs) > 0
}

// SniffTLSClientHello extracts the SNI hostname from a TLS ClientHello, reassembling the
// handshake across multiple TLS records when the ClientHello is fragmented.
func SniffTLSClientHello(b []byte) (string, bool) {
	// Record header: ContentType(1)==0x16, Version(2), Length(2); the handshake may span several records.
	p, ok := clientHelloHandshake(b)
	if !ok {
		return "", false
	}
	// HandshakeType(1)==0x01 (ClientHello), Length(3), Version(2), Random(32)
	if len(p) < 38 || p[0] != 0x01 {
		return "", false
	}
	pos := 4 + 2 + 32
	if pos >= len(p) {
		return "", false
	}
	// Session ID
	sidLen := int(p[pos])
	pos += 1 + sidLen
	if pos+2 > len(p) {
		return "", false
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(p[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(p) {
		return "", false
	}
	// Compression Methods
	compLen := int(p[pos])
	pos += 1 + compLen
	if pos+2 > len(p) {
		return "", false
	}
	// Extensions
	extTotal := int(binary.BigEndian.Uint16(p[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(p) {
		extEnd = len(p)
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(p[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(p[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name extension
			listLen := int(binary.BigEndian.Uint16(p[pos : pos+2]))
			q := pos + 2
			listEnd := q + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			for q+3 <= listEnd {
				nameType := p[q]
				nameLen := int(binary.BigEndian.Uint16(p[q+1 : q+3]))
				q += 3
				if q+nameLen > listEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					host := normalizeSniffedDomain(string(p[q : q+nameLen]))
					if host != "" {
						return host, true
					}
					return "", false
				}
				q += nameLen
			}
		}
		pos += extLen
	}
	return "", false
}

// isValidSniffDomain rejects IP literals, oversized names (>253 chars), and control/whitespace characters
// so sniffed SNI/Host values can never smuggle ports/CRLF into outbounds or bypass BanPrivateIP.
func normalizeSniffedDomain(raw string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" || len(host) > 253 {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == ':' || c == '@' {
			return ""
		}
	}
	return host
}

// SniffHTTPHost extracts the Host header from an HTTP/1.x request.
func SniffHTTPHost(b []byte) (string, bool) {
	if len(b) < 16 {
		return "", false
	}
	// Quick HTTP method prefix check
	switch b[0] {
	case 'G', 'P', 'H', 'D', 'O', 'C', 'T':
	default:
		return "", false
	}
	firstLineEnd := bytes.IndexByte(b, '\n')
	if firstLineEnd <= 4 || firstLineEnd > 2048 {
		return "", false
	}
	if !bytes.Contains(b[:firstLineEnd], []byte("HTTP/1.")) {
		return "", false
	}
	rest := b[firstLineEnd+1:]
	for len(rest) > 0 {
		nl := bytes.IndexByte(rest, '\n')
		var line []byte
		if nl >= 0 {
			line = rest[:nl]
			rest = rest[nl+1:]
		} else {
			line = rest
			rest = nil
		}
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			break
		}
		if len(line) >= 5 && (line[0] == 'H' || line[0] == 'h') &&
			(line[1] == 'o' || line[1] == 'O') &&
			(line[2] == 's' || line[2] == 'S') &&
			(line[3] == 't' || line[3] == 'T') && line[4] == ':' {
			val := strings.TrimSpace(string(line[5:]))
			if h, _, err := net.SplitHostPort(val); err == nil {
				val = h
			} else if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
				val = val[1 : len(val)-1]
			}
			host := normalizeSniffedDomain(val)
			if host != "" {
				return host, true
			}
			return "", false
		}
	}
	return "", false
}
