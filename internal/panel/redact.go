package panel

import (
	"errors"
	"net/url"
	"strings"
)

var secretQueryKeys = []string{
	"key",
	"token",
	"mukey",
	"mu_key",
	"webapi_key",
	"webapi_mukey",
	"access_token",
	"api_key",
	"apikey",
	"secret",
	"password",
	"passwd",
	"auth",
}

func asciiLower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func equalFoldASCII(s, lowerTarget string) bool {
	if len(s) != len(lowerTarget) {
		return false
	}
	for i := 0; i < len(lowerTarget); i++ {
		if asciiLower(s[i]) != lowerTarget[i] {
			return false
		}
	}
	return true
}

func hasPrefixFoldASCII(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		if asciiLower(s[i]) != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func isSecretQueryKey(k string) bool {
	for _, sk := range secretQueryKeys {
		if equalFoldASCII(k, sk) {
			return true
		}
	}
	return false
}

// redactURL masks userinfo passwords and secret query parameters so panel keys never reach logs.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid url>"
	}
	if u.User != nil {
		if _, hasPw := u.User.Password(); hasPw {
			if user := u.User.Username(); user != "" {
				u.User = url.User(user)
			} else {
				u.User = nil
			}
		}
	}
	if u.RawQuery != "" {
		if q, qerr := url.ParseQuery(u.RawQuery); qerr == nil {
			changed := false
			for k := range q {
				if isSecretQueryKey(k) {
					q.Set(k, "***")
					changed = true
				}
			}
			if changed {
				u.RawQuery = q.Encode()
			}
		}
		u.RawQuery = strings.TrimPrefix(redactQuerySecrets("?"+u.RawQuery), "?")
	}
	if u.Fragment != "" {
		if redactedFrag := strings.TrimPrefix(redactQuerySecrets("?"+u.Fragment), "?"); redactedFrag != u.Fragment {
			u.Fragment = redactedFrag
			u.RawFragment = ""
		}
	}
	return u.String()
}

// redactQuerySecrets masks secret query parameters (`?key=...`, `&token=...`, `&amp;token=...`, `;key=...`, etc.)
// directly on `s` using ASCII case-insensitive matching so invalid UTF-8 bytes or Unicode characters
// whose lowercase form changes byte length (`İ`, `K`) never desynchronize indices.
func redactQuerySecrets(s string) string {
	if !strings.ContainsAny(s, "?&;") {
		return s
	}
	var b strings.Builder
	wrote := false
	i := 0
	for i < len(s) {
		delimLen := 0
		switch s[i] {
		case '?', ';':
			delimLen = 1
		case '&':
			if hasPrefixFoldASCII(s[i:], "&amp;") {
				delimLen = 5
			} else {
				delimLen = 1
			}
		}
		if delimLen > 0 {
			keyPos := i + delimLen
			matchedKeyEqLen := 0
			for _, k := range secretQueryKeys {
				if keyPos+len(k) < len(s) && s[keyPos+len(k)] == '=' && hasPrefixFoldASCII(s[keyPos:], k) {
					matchedKeyEqLen = len(k) + 1
					break
				}
			}
			if matchedKeyEqLen > 0 {
				if !wrote {
					b.Grow(len(s))
					b.WriteString(s[:i])
					wrote = true
				}
				valStart := keyPos + matchedKeyEqLen
				b.WriteString(s[i:valStart])
				b.WriteString("***")
				j := valStart
				for j < len(s) {
					c := s[j]
					if c == '&' || c == ';' || c == '#' || c <= ' ' || c == '"' || c == '\'' || c == '<' || c == '>' || c == ')' || c == ']' {
						break
					}
					if c == ':' && (j+1 >= len(s) || s[j+1] <= ' ') {
						break
					}
					j++
				}
				i = j
				continue
			}
		}
		if wrote {
			b.WriteByte(s[i])
		}
		i++
	}
	if !wrote {
		return s
	}
	return b.String()
}

type redactedError struct {
	msg   string
	inner error
}

func (e redactedError) Error() string { return e.msg }
func (e redactedError) Unwrap() error { return e.inner }

type redactedMultiError struct {
	msg    string
	inners []error
}

func (e redactedMultiError) Error() string   { return e.msg }
func (e redactedMultiError) Unwrap() []error { return e.inners }

// RedactError rewrites *url.Error (and any nested errors) to hide secrets in URLs and error messages.
func RedactError(err error) error {
	return redactErr(err)
}

// redactErr rewrites *url.Error (returned by http.Client.Do) to hide secrets in its URL and nested errors.
func redactErr(err error) error {
	out, _ := redactErrChecked(err)
	return out
}

func redactErrChecked(err error) (error, bool) {
	if err == nil {
		return nil, false
	}
	if ue, ok := err.(*url.Error); ok {
		inner, _ := redactErrChecked(ue.Err)
		return &url.Error{Op: ue.Op, URL: redactURL(ue.URL), Err: inner}, true
	}
	if me, ok := err.(interface{ Unwrap() []error }); ok {
		orig := me.Unwrap()
		inners := make([]error, len(orig))
		changed := false
		origMsg := err.Error()
		msg := origMsg
		for i, ch := range orig {
			rc, chChanged := redactErrChecked(ch)
			if chChanged {
				changed = true
				if ch != nil && rc != nil {
					msg = strings.ReplaceAll(msg, ch.Error(), rc.Error())
				}
			}
			inners[i] = rc
		}
		msg = redactQuerySecrets(msg)
		if changed || msg != origMsg {
			return redactedMultiError{msg: msg, inners: inners}, true
		}
		return err, false
	}
	origInner := errors.Unwrap(err)
	redactedInner, innerChanged := redactErrChecked(origInner)
	origMsg := err.Error()
	msg := origMsg
	if innerChanged && origInner != nil && redactedInner != nil {
		msg = strings.ReplaceAll(msg, origInner.Error(), redactedInner.Error())
	}
	msg = redactQuerySecrets(msg)
	if innerChanged || msg != origMsg {
		return redactedError{msg: msg, inner: redactedInner}, true
	}
	return err, false
}
