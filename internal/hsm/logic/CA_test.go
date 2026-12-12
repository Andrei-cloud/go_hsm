package logic

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/pinblock"
)

func encryptTestPinBlock(t *testing.T, keyHex, pin, pan string, format pinblock.PinBlockFormat) string {
	t.Helper()

	clearBlockHex, err := pinblock.EncodePinBlock(pin, pan, format)
	if err != nil {
		t.Fatalf("EncodePinBlock failed: %v", err)
	}

	clearBlock, err := hex.DecodeString(clearBlockHex)
	if err != nil {
		t.Fatalf("decode clear PIN block: %v", err)
	}

	keyBytes, err := hex.DecodeString(keyHex)
	if err != nil {
		t.Fatalf("decode key hex: %v", err)
	}

	enc, err := cryptPinBlock(keyBytes, clearBlock, true)
	if err != nil {
		t.Fatalf("cryptPinBlock(encrypt) failed: %v", err)
	}

	return strings.ToUpper(hex.EncodeToString(enc))
}

func decryptTestPinBlock(t *testing.T, keyHex, encBlockHex, pan string, format pinblock.PinBlockFormat) string {
	t.Helper()

	encBytes, err := hex.DecodeString(encBlockHex)
	if err != nil {
		t.Fatalf("decode encrypted PIN block: %v", err)
	}

	keyBytes, err := hex.DecodeString(keyHex)
	if err != nil {
		t.Fatalf("decode key hex: %v", err)
	}

	plain, err := cryptPinBlock(keyBytes, encBytes, false)
	if err != nil {
		t.Fatalf("cryptPinBlock(decrypt) failed: %v", err)
	}

	pin, err := pinblock.DecodePinBlock(hex.EncodeToString(plain), pan, format)
	if err != nil {
		t.Fatalf("DecodePinBlock failed: %v", err)
	}

	return pin
}

func TestExecuteCA(t *testing.T) {
	t.Parallel()

	if err := SetupTestLMKProvider(); err != nil {
		t.Fatalf("Failed to setup test LMK provider: %v", err)
	}

	// Keys with valid odd DES parity (test LMK provider treats them as clear keys on decrypt).
	const (
		srcKeyHex    = "0123456789ABCDEFFEDCBA9876543210"
		dstKeyHex    = "FEDCBA98765432100123456789ABCDEF"
		badParityHex = "00000000000000000000000000000000"
		validTPK     = "U" + srcKeyHex
		validZPK     = "U" + dstKeyHex
		accountNum12 = "456789012345"
		testPIN      = "4321"
	)

	iso0Enc := encryptTestPinBlock(t, srcKeyHex, testPIN, accountNum12, pinblock.ISO0)
	iso1Enc := encryptTestPinBlock(t, srcKeyHex, testPIN, "", pinblock.ISO1)
	iso3Enc := encryptTestPinBlock(t, srcKeyHex, testPIN, accountNum12, pinblock.ISO3)
	ibmEnc := encryptTestPinBlock(t, srcKeyHex, testPIN, "", pinblock.IBM3624)

	tests := []struct {
		name      string
		input     string
		wantDst   string
		dstFormat pinblock.PinBlockFormat
		wantPAN   string
		expErr    error
	}{
		{
			name: "ShortInput", input: "\x00", wantDst: "", dstFormat: 0, wantPAN: "",
			expErr: errorcodes.Err15,
		},
		{
			name: "BadSrcScheme", input: "Z" + strings.Repeat("0", 50), wantDst: "", dstFormat: 0, wantPAN: "",
			expErr: errorcodes.Err15,
		},
		{
			name: "InvalidSourceKeyLength", input: "U1234", wantDst: "", dstFormat: 0, wantPAN: "",
			expErr: errorcodes.Err15,
		},
		{
			name: "MissingDestinationKey", input: validTPK, wantDst: "", dstFormat: 0, wantPAN: "",
			expErr: errorcodes.Err15,
		},
		{
			name: "InvalidDestScheme", input: validTPK + "Z1234567890ABCDEF1234567890ABCDEF",
			wantDst: "", dstFormat: 0, wantPAN: "", expErr: errorcodes.Err15,
		},
		{
			name: "ShortDestinationKey", input: validTPK + "U1234",
			wantDst: "", dstFormat: 0, wantPAN: "", expErr: errorcodes.Err15,
		},
		{
			name: "TruncatedAfterKeys", input: validTPK + validZPK + "12",
			wantDst: "", dstFormat: 0, wantPAN: "", expErr: errorcodes.Err15,
		},
		{
			name: "BadSourceKeyParity", input: "U" + badParityHex + validZPK + "12" + iso0Enc + "0101" + accountNum12,
			wantDst: "", dstFormat: 0, wantPAN: "", expErr: errorcodes.Err10,
		},
		{
			name: "BadDestinationKeyParity", input: validTPK + "U" + badParityHex + "12" + iso0Enc + "0101" + accountNum12,
			wantDst: "", dstFormat: 0, wantPAN: "", expErr: errorcodes.Err11,
		},
		{
			name: "InvalidFormatCode", input: validTPK + validZPK + "12" + iso0Enc + "9901" + accountNum12,
			wantDst: "", dstFormat: 0, wantPAN: "", expErr: errorcodes.Err23,
		},
		{
			name: "MissingPANForISO3Destination", input: validTPK + validZPK + "12" + iso1Enc + "0547",
			wantDst: "", dstFormat: 0, wantPAN: "", expErr: errorcodes.Err15,
		},
		{
			name: "TranslateISO0ToISO0", input: validTPK + validZPK + "12" + iso0Enc + "0101" + accountNum12,
			wantDst: "01", dstFormat: pinblock.ISO0, wantPAN: accountNum12, expErr: nil,
		},
		{
			name: "TranslateISO0ToISO3", input: validTPK + validZPK + "12" + iso0Enc + "0147" + accountNum12,
			wantDst: "47", dstFormat: pinblock.ISO3, wantPAN: accountNum12, expErr: nil,
		},
		{
			name: "TranslateISO3ToISO0", input: validTPK + validZPK + "12" + iso3Enc + "4701" + accountNum12,
			wantDst: "01", dstFormat: pinblock.ISO0, wantPAN: accountNum12, expErr: nil,
		},
		{
			name: "TranslateISO1ToISO0UsesDestinationPAN", input: validTPK + validZPK + "12" + iso1Enc + "0501" + accountNum12,
			wantDst: "01", dstFormat: pinblock.ISO0, wantPAN: accountNum12, expErr: nil,
		},
		{
			name: "TranslateISO1ToISO3UsesDestinationPAN", input: validTPK + validZPK + "12" + iso1Enc + "0547" + accountNum12,
			wantDst: "47", dstFormat: pinblock.ISO3, wantPAN: accountNum12, expErr: nil,
		},
		{
			name: "TranslateIBM3624ToISO1WithoutPAN", input: validTPK + validZPK + "12" + ibmEnc + "0305",
			wantDst: "05", dstFormat: pinblock.ISO1, wantPAN: "", expErr: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			resp, err := ExecuteCA([]byte(tc.input))
			if tc.expErr != nil {
				if !errors.Is(err, tc.expErr) {
					t.Fatalf("error = %v, want %v", err, tc.expErr)
				}

				if resp != nil {
					t.Fatalf("expected nil response on error, got %q", string(resp))
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			// Response: CB00 + 2-digit PIN len + 16-hex PIN block + 2-char format.
			const wantLen = 4 + 2 + 16 + 2
			if len(resp) != wantLen {
				t.Fatalf("response length = %d (%q), want %d", len(resp), string(resp), wantLen)
			}

			if string(resp[:6]) != "CB0004" {
				t.Errorf("header+len = %q, want CB0004", string(resp[:6]))
			}

			if string(resp[22:24]) != tc.wantDst {
				t.Errorf("dst format = %q, want %q", string(resp[22:24]), tc.wantDst)
			}

			gotPIN := decryptTestPinBlock(t, dstKeyHex, string(resp[6:22]), tc.wantPAN, tc.dstFormat)
			if gotPIN != testPIN {
				t.Errorf("translated PIN = %q, want %q", gotPIN, testPIN)
			}
		})
	}
}
