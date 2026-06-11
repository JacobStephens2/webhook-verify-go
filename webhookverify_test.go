package webhookverify

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

const secret = "whsec_test_4f8a2b"

func TestSafeEqual(t *testing.T) {
	cases := []struct {
		name string
		a, b string
		want bool
	}{
		{"equal strings", "abc123", "abc123", true},
		{"differing strings of equal length", "abc123", "abc124", false},
		{"different length", "abc", "abcd", false},
		{"empty strings", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SafeEqual(tc.a, tc.b); got != tc.want {
				t.Errorf("SafeEqual(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestSignVerifyBody(t *testing.T) {
	body := []byte(`{"event":"settlement.complete","amount":1250}`)

	t.Run("round-trips with defaults (sha256 hex)", func(t *testing.T) {
		sig := SignBody(body, secret, nil)
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(sig) {
			t.Errorf("signature %q is not 64 hex chars", sig)
		}
		if !VerifyBody(body, sig, secret, nil) {
			t.Error("round-trip failed")
		}
	})

	t.Run("round-trips sha1 base64", func(t *testing.T) {
		opts := &BodyOptions{Algorithm: SHA1, Encoding: Base64}
		sig := SignBody(body, secret, opts)
		if !VerifyBody(body, sig, secret, opts) {
			t.Error("round-trip failed")
		}
	})

	t.Run("signs multi-byte UTF-8 consistently", func(t *testing.T) {
		utf8 := []byte(`{"name":"Sébastien — naïve"}`)
		if !VerifyBody(utf8, SignBody(utf8, secret, nil), secret, nil) {
			t.Error("round-trip failed")
		}
	})

	t.Run("rejects a tampered body", func(t *testing.T) {
		sig := SignBody(body, secret, nil)
		tampered := []byte(strings.Replace(string(body), "1250", "9250", 1))
		if VerifyBody(tampered, sig, secret, nil) {
			t.Error("tampered body verified")
		}
	})

	t.Run("rejects the wrong secret", func(t *testing.T) {
		if VerifyBody(body, SignBody(body, secret, nil), "other-secret", nil) {
			t.Error("wrong secret verified")
		}
	})

	t.Run("rejects a missing signature", func(t *testing.T) {
		if VerifyBody(body, "", secret, nil) {
			t.Error("empty signature verified")
		}
	})
}

func TestVerifyGitHub(t *testing.T) {
	body := []byte(`{"action":"opened","number":7}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	header := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	t.Run("accepts a valid X-Hub-Signature-256 header", func(t *testing.T) {
		if !VerifyGitHub(body, header, secret) {
			t.Error("valid header rejected")
		}
	})

	t.Run("rejects a header without the sha256= prefix", func(t *testing.T) {
		if VerifyGitHub(body, strings.TrimPrefix(header, "sha256="), secret) {
			t.Error("unprefixed header verified")
		}
	})

	t.Run("rejects a tampered body and a missing header", func(t *testing.T) {
		if VerifyGitHub(append(body, ' '), header, secret) {
			t.Error("tampered body verified")
		}
		if VerifyGitHub(body, "", secret) {
			t.Error("missing header verified")
		}
	})
}

func TestSignVerifyTimestamped(t *testing.T) {
	body := []byte(`{"id":"evt_123","type":"charge.succeeded"}`)
	const now int64 = 1_750_000_000
	at := func(seconds int64) time.Time { return time.Unix(seconds, 0) }

	t.Run("round-trips within the tolerance window", func(t *testing.T) {
		header := SignTimestamped(body, secret, now)
		if !regexp.MustCompile(`^t=\d+,v1=[0-9a-f]{64}$`).MatchString(header) {
			t.Errorf("header %q has unexpected shape", header)
		}
		if !VerifyTimestamped(body, header, secret, &TimestampedOptions{Now: at(now + 60)}) {
			t.Error("round-trip failed")
		}
	})

	t.Run("rejects a timestamp older than the tolerance", func(t *testing.T) {
		header := SignTimestamped(body, secret, now)
		if VerifyTimestamped(body, header, secret, &TimestampedOptions{Now: at(now + 301)}) {
			t.Error("stale timestamp verified")
		}
	})

	t.Run("rejects a timestamp too far in the future (clock skew bound)", func(t *testing.T) {
		header := SignTimestamped(body, secret, now+400)
		if VerifyTimestamped(body, header, secret, &TimestampedOptions{Now: at(now)}) {
			t.Error("future timestamp verified")
		}
	})

	t.Run("honors a custom tolerance", func(t *testing.T) {
		header := SignTimestamped(body, secret, now)
		opts := &TimestampedOptions{Now: at(now + 500), Tolerance: 600 * time.Second}
		if !VerifyTimestamped(body, header, secret, opts) {
			t.Error("custom tolerance not honored")
		}
	})

	t.Run("accepts any one of multiple v1 entries (key rotation)", func(t *testing.T) {
		valid := strings.SplitN(SignTimestamped(body, secret, now), "v1=", 2)[1]
		header := "t=1750000000,v1=" + strings.Repeat("0", 64) + ",v1=" + valid
		if !VerifyTimestamped(body, header, secret, &TimestampedOptions{Now: at(now)}) {
			t.Error("rotation header rejected")
		}
	})

	t.Run("rejects when the timestamp in the header was altered", func(t *testing.T) {
		header := strings.Replace(SignTimestamped(body, secret, now), "t=1750000000", "t=1750000010", 1)
		if VerifyTimestamped(body, header, secret, &TimestampedOptions{Now: at(now)}) {
			t.Error("altered timestamp verified")
		}
	})

	t.Run("rejects malformed and missing headers", func(t *testing.T) {
		opts := &TimestampedOptions{Now: at(now)}
		for _, header := range []string{
			"",
			"not-a-signature",
			"t=soon,v1=" + strings.Repeat("0", 64),
			"t=1750000000",
		} {
			if VerifyTimestamped(body, header, secret, opts) {
				t.Errorf("malformed header %q verified", header)
			}
		}
	})
}

func twilioStyleSignature(url string, params map[string]string, key string) string {
	data := url
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		data += k + params[k]
	}
	mac := hmac.New(sha1.New, []byte(key))
	mac.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestVerifyTwilio(t *testing.T) {
	url := "https://app.example.com/sms/status?source=twilio"
	params := map[string]string{
		"MessageSid":    "SM1234",
		"MessageStatus": "delivered",
		"To":            "+15551230000",
	}
	authToken := "twilio-auth-token"
	header := twilioStyleSignature(url, params, authToken)

	t.Run("accepts a valid signature", func(t *testing.T) {
		if !VerifyTwilio(url, params, header, authToken) {
			t.Error("valid signature rejected")
		}
	})

	t.Run("rejects a tampered param value", func(t *testing.T) {
		tampered := map[string]string{
			"MessageSid":    "SM1234",
			"MessageStatus": "failed",
			"To":            "+15551230000",
		}
		if VerifyTwilio(url, tampered, header, authToken) {
			t.Error("tampered params verified")
		}
	})

	t.Run("rejects a different URL (the proxy gotcha)", func(t *testing.T) {
		if VerifyTwilio("http://internal:8080/sms/status?source=twilio", params, header, authToken) {
			t.Error("internal URL verified")
		}
	})

	t.Run("rejects the wrong auth token and a missing header", func(t *testing.T) {
		if VerifyTwilio(url, params, header, "wrong-token") {
			t.Error("wrong token verified")
		}
		if VerifyTwilio(url, params, "", authToken) {
			t.Error("missing header verified")
		}
	})
}

func TestVerifyMandrill(t *testing.T) {
	url := "https://app.example.com/webhooks/mandrill"
	params := map[string]string{"mandrill_events": `[{"event":"open","_id":"abc123"}]`}
	webhookKey := "mandrill-webhook-key"
	header := twilioStyleSignature(url, params, webhookKey)

	t.Run("accepts a valid X-Mandrill-Signature", func(t *testing.T) {
		if !VerifyMandrill(url, params, header, webhookKey) {
			t.Error("valid signature rejected")
		}
	})

	t.Run("rejects tampered events, the wrong key, and a missing header", func(t *testing.T) {
		if VerifyMandrill(url, map[string]string{"mandrill_events": "[]"}, header, webhookKey) {
			t.Error("tampered events verified")
		}
		if VerifyMandrill(url, params, header, "wrong-key") {
			t.Error("wrong key verified")
		}
		if VerifyMandrill(url, params, "", webhookKey) {
			t.Error("missing header verified")
		}
	})
}

// Parity vectors generated by the TypeScript twin
// (github.com/JacobStephens2/webhook-verify v0.1.0, Node 22). Both
// implementations must produce these exact signatures.
func TestTypeScriptParity(t *testing.T) {
	body := []byte(`{"event":"settlement.complete","amount":1250}`)

	t.Run("signBody defaults", func(t *testing.T) {
		want := "16dea79bccac7b108944a8d63e353a5e7eadb12e5dae966e6fb7aa6713811793"
		if got := SignBody(body, secret, nil); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	})

	t.Run("signBody sha1 base64", func(t *testing.T) {
		want := "cypvRiM2kj2G/FstWOMtepc5m8E="
		if got := SignBody(body, secret, &BodyOptions{Algorithm: SHA1, Encoding: Base64}); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	})

	t.Run("signBody sha512", func(t *testing.T) {
		want := "d10987f0d1740fd1d6a59249a8946f86526dc3e082b7fd45f2dffbe05e3864da" +
			"4eebf8526b5b2695d86edcd5ba4c91384aa3aba1835a16beb4f261cab4c725b2"
		if got := SignBody(body, secret, &BodyOptions{Algorithm: SHA512}); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	})

	t.Run("signBody multi-byte UTF-8", func(t *testing.T) {
		want := "5a97e4608be54e3fcab9960d7f10520479b6ef72884b036a244035fdec97fd19"
		if got := SignBody([]byte(`{"name":"Sébastien — naïve"}`), secret, nil); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	})

	t.Run("signTimestamped", func(t *testing.T) {
		want := "t=1750000000,v1=c08418affc59e04f3beb9792f81c88736b5b8fbbe458900e316df5946057c5f9"
		if got := SignTimestamped([]byte(`{"id":"evt_123","type":"charge.succeeded"}`), secret, 1750000000); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	})

	t.Run("twilio-style signature", func(t *testing.T) {
		header := "kJxyGmwQzVLoTNiVO6rrj/BhB7U="
		params := map[string]string{
			"MessageSid":    "SM1234",
			"MessageStatus": "delivered",
			"To":            "+15551230000",
		}
		if !VerifyTwilio("https://app.example.com/sms/status?source=twilio", params, header, "twilio-auth-token") {
			t.Error("TypeScript-generated Twilio signature rejected")
		}
	})

	t.Run("mandrill-style signature", func(t *testing.T) {
		header := "Wgxl2bhzlMdVvpNnX0kLOZR2oBo="
		params := map[string]string{"mandrill_events": `[{"event":"open","_id":"abc123"}]`}
		if !VerifyMandrill("https://app.example.com/webhooks/mandrill", params, header, "mandrill-webhook-key") {
			t.Error("TypeScript-generated Mandrill signature rejected")
		}
	})
}
