package logic

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/pinblock"
)

// The test LMK provider returns an "encrypted" key as the clear key.
const (
	jPinKeyHex  = "0123456789ABCDEFFEDCBA9876543210"
	jBadParity  = "00000000000000000000000000000000"
	jAccount    = "400000123456"
	jPIN        = "4321"
	jFormatISO0 = "01"
)

// jeToLMK runs JE for pin and returns the PIN under the LMK.
func jeToLMK(t *testing.T, pin string) string {
	t.Helper()

	block := encryptTestPinBlock(t, jPinKeyHex, pin, jAccount, pinblock.ISO0)

	resp, err := ExecuteJE([]byte("U" + jPinKeyHex + block + jFormatISO0 + jAccount))
	if err != nil {
		t.Fatalf("JE: %v", err)
	}

	if string(resp[:4]) != "JF00" || len(resp) != 4+len(pin)+1 {
		t.Fatalf("JE response = %q", string(resp))
	}

	return string(resp[4:])
}

func TestExecuteJEandJC(t *testing.T) {
	t.Parallel()

	if err := SetupTestLMKProvider(); err != nil {
		t.Fatalf("setup: %v", err)
	}

	block := encryptTestPinBlock(t, jPinKeyHex, jPIN, jAccount, pinblock.ISO0)
	want := jeToLMK(t, jPIN)
	keyed := "U" + jPinKeyHex

	tests := []struct {
		name    string
		input   string
		wantErr error
	}{
		{name: "ISO 0 block", input: "U" + jPinKeyHex + block + jFormatISO0 + jAccount, wantErr: nil},
		{name: "key parity", input: "U" + jBadParity + block + jFormatISO0 + jAccount, wantErr: errorcodes.Err10},
		{name: "bad key scheme", input: "Q" + jPinKeyHex + block + jFormatISO0 + jAccount, wantErr: errorcodes.Err15},
		{name: "unknown format", input: "U" + jPinKeyHex + block + "99" + jAccount, wantErr: errorcodes.Err23},
		{name: "block not hex", input: keyed + "ZZZZZZZZZZZZZZZZ" + jFormatISO0 + jAccount, wantErr: errorcodes.Err15},
		{name: "wrong account for the block", input: keyed + block + jFormatISO0 + "999999999999", wantErr: errorcodes.Err20},
		{name: "truncated", input: "U" + jPinKeyHex + block + jFormatISO0 + "4000", wantErr: errorcodes.Err15},
	}

	for _, cmd := range []struct {
		code string
		exec func([]byte) ([]byte, error)
	}{{code: "JF", exec: ExecuteJE}, {code: "JD", exec: ExecuteJC}} {
		for _, test := range tests {
			t.Run(cmd.code+" "+test.name, func(t *testing.T) {
				t.Parallel()

				resp, err := cmd.exec([]byte(test.input))
				if !errors.Is(err, test.wantErr) {
					t.Fatalf("error = %v, want %v (resp %q)", err, test.wantErr, string(resp))
				}

				if test.wantErr == nil && string(resp) != cmd.code+"00"+want {
					t.Errorf("response = %q, want %q", string(resp), cmd.code+"00"+want)
				}
			})
		}
	}
}

func TestExecuteJG(t *testing.T) {
	t.Parallel()

	if err := SetupTestLMKProvider(); err != nil {
		t.Fatalf("setup: %v", err)
	}

	enc := jeToLMK(t, jPIN)
	keyed := "U" + jPinKeyHex
	iso0, iso3 := pinblock.ISO0, pinblock.ISO3

	tests := []struct {
		name    string
		input   string
		format  pinblock.PinBlockFormat
		wantErr error
	}{
		{name: "back to ISO 0", input: keyed + "01" + jAccount + enc, format: iso0, wantErr: nil},
		{name: "to ISO 3", input: keyed + "47" + jAccount + enc, format: iso3, wantErr: nil},
		{name: "trailing LMK identifier", input: keyed + "01" + jAccount + enc + "%00", format: iso0, wantErr: nil},
		{name: "other account", input: keyed + "01" + "400000123457" + enc, format: iso0, wantErr: errorcodes.Err14},
		{name: "PIN under LMK too short", input: keyed + "01" + jAccount + "1234", format: iso0, wantErr: errorcodes.Err24},
		{name: "unknown format", input: keyed + "99" + jAccount + enc, format: iso0, wantErr: errorcodes.Err23},
		{name: "key parity", input: "U" + jBadParity + "01" + jAccount + enc, format: iso0, wantErr: errorcodes.Err11},
		{name: "truncated", input: keyed + "01" + "4000", format: iso0, wantErr: errorcodes.Err15},
		{name: "junk after PIN", input: keyed + "01" + jAccount + enc + "XYZ", format: iso0, wantErr: errorcodes.Err14},
		{name: "malformed LMK id", input: keyed + "01" + jAccount + enc + "%X", format: iso0, wantErr: errorcodes.Err15},
		{name: "empty PIN under LMK", input: keyed + "01" + jAccount, format: iso0, wantErr: errorcodes.Err15},
		{name: "LMK id, no PIN", input: keyed + "01" + jAccount + "%00", format: iso0, wantErr: errorcodes.Err15},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			resp, err := ExecuteJG([]byte(test.input))
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("error = %v, want %v (resp %q)", err, test.wantErr, string(resp))
			}

			if test.wantErr != nil {
				return
			}

			if string(resp[:4]) != "JH00" || len(resp) != 4+pinBlockHexLen {
				t.Fatalf("response = %q, want JH00 + 16H", string(resp))
			}

			if pin := openTestPinBlock(t, string(resp[4:]), test.format); pin != jPIN {
				t.Errorf("JG block decodes to %q, want %s", pin, jPIN)
			}
		})
	}
}

// openTestPinBlock decrypts a PIN block under the test PIN key and decodes the PIN.
func openTestPinBlock(t *testing.T, blockHex string, format pinblock.PinBlockFormat) string {
	t.Helper()

	key, _ := hex.DecodeString(jPinKeyHex)
	block, _ := hex.DecodeString(blockHex)

	plain, err := cryptPinBlock(key, block, false)
	if err != nil {
		t.Fatalf("decrypt PIN block: %v", err)
	}

	pin, err := pinblock.DecodePinBlock(strings.ToUpper(hex.EncodeToString(plain)), jAccount, format)
	if err != nil {
		t.Fatalf("decode PIN block: %v", err)
	}

	return pin
}
