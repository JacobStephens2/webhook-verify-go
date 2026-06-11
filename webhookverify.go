// Package webhookverify provides tiny, dependency-free HMAC webhook
// verifiers - the Go twin of github.com/JacobStephens2/webhook-verify.
//
// Every provider's scheme is the same primitive - a shared secret, an HMAC
// over bytes both sides can reconstruct, a constant-time compare - in one of
// three dialects: raw body (GitHub-style), timestamped with replay tolerance
// (Stripe-style), and URL + sorted params (Twilio, Mandrill).
//
// Every verifier returns a bool and treats a missing or malformed header as
// false - nothing panics on attacker-controlled input.
package webhookverify

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // Twilio and Mandrill sign with HMAC-SHA1; the scheme is theirs.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Algorithm selects the HMAC hash. The zero value is SHA256.
type Algorithm int

const (
	SHA256 Algorithm = iota
	SHA1
	SHA512
)

// Encoding selects how the HMAC digest is encoded into the signature
// string. The zero value is Hex.
type Encoding int

const (
	Hex Encoding = iota
	Base64
)

// BodyOptions configures the raw-body dialect. The zero value (and a nil
// pointer) means HMAC-SHA256, hex-encoded.
type BodyOptions struct {
	Algorithm Algorithm
	Encoding  Encoding
}

// TimestampedOptions configures VerifyTimestamped. The zero value (and a
// nil pointer) means a 5-minute tolerance and the real clock.
type TimestampedOptions struct {
	// Tolerance is the maximum allowed age (and future clock skew),
	// truncated to whole seconds. Zero means the default, 5 minutes.
	Tolerance time.Duration
	// Now is an injectable clock for tests. The zero value means time.Now().
	Now time.Time
}

// SafeEqual reports whether two strings are equal, in constant time.
// Length differences return false immediately - length is not a secret in
// any scheme here.
func SafeEqual(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}

func hmacDigest(data []byte, secret string, algorithm Algorithm, encoding Encoding) string {
	var newHash func() hash.Hash
	switch algorithm {
	case SHA1:
		newHash = sha1.New
	case SHA512:
		newHash = sha512.New
	default:
		newHash = sha256.New
	}
	mac := hmac.New(newHash, []byte(secret))
	mac.Write(data)
	sum := mac.Sum(nil)
	if encoding == Base64 {
		return base64.StdEncoding.EncodeToString(sum)
	}
	return hex.EncodeToString(sum)
}

// SignBody is the raw-body dialect, producer side: an HMAC over the exact
// bytes you send. Pair with VerifyBody on the receiving service. A nil opts
// means HMAC-SHA256, hex-encoded.
func SignBody(rawBody []byte, secret string, opts *BodyOptions) string {
	if opts == nil {
		opts = &BodyOptions{}
	}
	return hmacDigest(rawBody, secret, opts.Algorithm, opts.Encoding)
}

// VerifyBody is the raw-body dialect, receiver side. rawBody must be the
// unparsed request bytes - verifying a re-serialized parse is the classic
// way this fails.
func VerifyBody(rawBody []byte, signature, secret string, opts *BodyOptions) bool {
	if signature == "" {
		return false
	}
	return SafeEqual(SignBody(rawBody, secret, opts), signature)
}

// VerifyGitHub verifies GitHub's X-Hub-Signature-256 header: "sha256=" +
// hex HMAC-SHA256 of the raw body, keyed with the webhook secret.
func VerifyGitHub(rawBody []byte, header, secret string) bool {
	signature, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return false
	}
	return VerifyBody(rawBody, signature, secret, nil)
}

// SignTimestamped is the timestamped dialect, producer side: Stripe-style
// "t=<unix>,v1=<hex>" where the signed payload is "<t>.<rawBody>". The
// timestamp is what gives the receiver a replay defense.
func SignTimestamped(rawBody []byte, secret string, timestampSeconds int64) string {
	t := strconv.FormatInt(timestampSeconds, 10)
	signature := hmacDigest([]byte(t+"."+string(rawBody)), secret, SHA256, Hex)
	return "t=" + t + ",v1=" + signature
}

// VerifyTimestamped is the timestamped dialect, receiver side. Accepts
// multiple v1 entries in one header (sent during key rotation); any single
// match passes. Rejects timestamps outside the tolerance window in either
// direction.
func VerifyTimestamped(rawBody []byte, header, secret string, opts *TimestampedOptions) bool {
	if header == "" {
		return false
	}
	tolerance := 5 * time.Minute
	now := time.Now()
	if opts != nil {
		if opts.Tolerance != 0 {
			tolerance = opts.Tolerance
		}
		if !opts.Now.IsZero() {
			now = opts.Now
		}
	}

	var timestamp int64
	haveTimestamp := false
	var candidates []string
	for _, part := range strings.Split(header, ",") {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "t":
			t, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
			if err != nil {
				return false
			}
			timestamp = t
			haveTimestamp = true
		case "v1":
			candidates = append(candidates, strings.TrimSpace(value))
		}
	}
	if !haveTimestamp || len(candidates) == 0 {
		return false
	}

	// Compare in whole seconds to avoid Duration overflow on absurd
	// timestamps; webhook timestamps are unix seconds anyway.
	age := now.Unix() - timestamp
	if age < 0 {
		age = -age
	}
	if age > int64(tolerance/time.Second) {
		return false
	}

	t := strconv.FormatInt(timestamp, 10)
	expected := hmacDigest([]byte(t+"."+string(rawBody)), secret, SHA256, Hex)
	for _, candidate := range candidates {
		if SafeEqual(expected, candidate) {
			return true
		}
	}
	return false
}

// urlParamsBase builds the base both Twilio and Mandrill sign: the public
// webhook URL with every POST param appended in key order, as key then
// value, no separators.
func urlParamsBase(url string, params map[string]string) string {
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(url)
	for _, key := range keys {
		b.WriteString(key)
		b.WriteString(params[key])
	}
	return b.String()
}

// VerifyTwilio verifies Twilio's X-Twilio-Signature: base64 HMAC-SHA1 over
// the URL + sorted params base, keyed with the account's auth token. url
// must be the public URL Twilio called, query string included - not what
// your app sees behind a proxy.
func VerifyTwilio(url string, params map[string]string, header, authToken string) bool {
	if header == "" {
		return false
	}
	expected := hmacDigest([]byte(urlParamsBase(url, params)), authToken, SHA1, Base64)
	return SafeEqual(expected, header)
}

// VerifyMandrill verifies Mandrill's X-Mandrill-Signature: same
// construction as Twilio's, keyed with the webhook key from the Mandrill
// webhook settings page. The signed URL is the webhook URL exactly as
// configured in Mandrill.
func VerifyMandrill(url string, params map[string]string, header, webhookKey string) bool {
	if header == "" {
		return false
	}
	expected := hmacDigest([]byte(urlParamsBase(url, params)), webhookKey, SHA1, Base64)
	return SafeEqual(expected, header)
}
