package logic

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
)

func TestExecuteHA(t *testing.T) {
	t.Parallel()

	if err := SetupTestLMKProvider(); err != nil {
		t.Fatalf("failed to setup test LMK provider: %v", err)
	}

	// The test LMK provider returns the "encrypted" TMK as the clear TMK.
	const (
		tmkHex       = "0123456789ABCDEFFEDCBA9876543210"
		tmkTripleHex = tmkHex + "89ABCDEF01234567"
		badParityHex = "00000000000000000000000000000000"
	)

	tests := []struct {
		name    string
		input   string
		tmkHex  string
		wantErr error
	}{
		{name: "double TMK, no options", input: "U" + tmkHex, tmkHex: tmkHex, wantErr: nil},
		{name: "triple TMK", input: "T" + tmkTripleHex, tmkHex: tmkTripleHex, wantErr: nil},
		{name: "default schemes", input: "U" + tmkHex + ";000", tmkHex: tmkHex, wantErr: nil},
		{name: "explicit X and U", input: "U" + tmkHex + ";XU0", tmkHex: tmkHex, wantErr: nil},
		{name: "with LMK identifier", input: "U" + tmkHex + ";XU0%00", tmkHex: tmkHex, wantErr: nil},
		{name: "empty input", input: "", tmkHex: "", wantErr: errorcodes.Err15},
		{name: "short TMK", input: "U0123", tmkHex: "", wantErr: errorcodes.Err15},
		{name: "TMK not hex", input: "U" + strings.Repeat("G", 32), tmkHex: "", wantErr: errorcodes.Err15},
		{name: "TMK parity error", input: "U" + badParityHex, tmkHex: "", wantErr: errorcodes.Err10},
		{name: "variant scheme under TMK", input: "U" + tmkHex + ";UU0", tmkHex: "", wantErr: errorcodes.Err26},
		{name: "single-length scheme under TMK", input: "U" + tmkHex + ";ZU0", tmkHex: "", wantErr: errorcodes.Err27},
		{name: "triple-length scheme under LMK", input: "U" + tmkHex + ";XT0", tmkHex: "", wantErr: errorcodes.Err27},
		{name: "unknown scheme under LMK", input: "U" + tmkHex + ";XQ0", tmkHex: "", wantErr: errorcodes.Err26},
		{name: "reserved field not zero", input: "U" + tmkHex + ";XU1", tmkHex: "", wantErr: errorcodes.Err15},
		{name: "incomplete scheme fields", input: "U" + tmkHex + ";XU", tmkHex: "", wantErr: errorcodes.Err15},
		{name: "incomplete LMK identifier", input: "U" + tmkHex + "%0", tmkHex: "", wantErr: errorcodes.Err15},
		{name: "trailing data", input: "U" + tmkHex + "Q", tmkHex: "", wantErr: errorcodes.Err15},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			resp, err := ExecuteHA([]byte(test.input))
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("error = %v, want %v", err, test.wantErr)
			}

			if test.wantErr != nil {
				if resp != nil {
					t.Fatalf("expected nil response on error, got %q", string(resp))
				}

				return
			}

			checkHAResponse(t, resp, test.tmkHex)
		})
	}
}

// checkHAResponse checks "HB00" + 'X' + TAK under TMK + 'U' + TAK under LMK, where the
// TAK is the test provider's deterministic random key.
func checkHAResponse(t *testing.T, resp []byte, tmkHex string) {
	t.Helper()

	const wantLen = 4 + 1 + 32 + 1 + 32
	if len(resp) != wantLen {
		t.Fatalf("response length = %d (%q), want %d", len(resp), string(resp), wantLen)
	}

	if string(resp[:5]) != "HB00X" || resp[37] != 'U' {
		t.Fatalf("response framing = %q, want HB00X…U…", string(resp))
	}

	wantTMK, wantLMK := expectedHAKeys(t, tmkHex)

	if got := string(resp[5:37]); got != wantTMK {
		t.Errorf("TAK under TMK = %s, want %s", got, wantTMK)
	}

	if got := string(resp[38:]); got != wantLMK {
		t.Errorf("TAK under LMK = %s, want %s", got, wantLMK)
	}
}

// expectedHAKeys returns the hex of the test TAK under the TMK (ECB) and under the test LMK.
func expectedHAKeys(t *testing.T, tmkHex string) (string, string) {
	t.Helper()

	tak, err := testRandomKey(doubleKeyLength)
	if err != nil {
		t.Fatalf("test random key: %v", err)
	}

	tmk, err := hex.DecodeString(tmkHex)
	if err != nil {
		t.Fatalf("decode TMK: %v", err)
	}

	underTMK, err := underZMK(tmk, tak, true)
	if err != nil {
		t.Fatalf("encrypt under TMK: %v", err)
	}

	lmk, err := hex.DecodeString(testLMKKeyHex)
	if err != nil {
		t.Fatalf("decode test LMK: %v", err)
	}

	underLMK, err := testEncryptWithLMK(tak, lmk)
	if err != nil {
		t.Fatalf("encrypt under LMK: %v", err)
	}

	return strings.ToUpper(hex.EncodeToString(underTMK)), strings.ToUpper(hex.EncodeToString(underLMK))
}
