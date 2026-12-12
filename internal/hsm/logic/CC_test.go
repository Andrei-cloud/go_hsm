package logic

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/pinblock"
)

func TestExecuteCC(t *testing.T) {
	t.Parallel()

	if err := SetupTestLMKProvider(); err != nil {
		t.Fatalf("Failed to setup test LMK provider: %v", err)
	}

	// Keys with valid odd DES parity (the test LMK provider treats them as clear keys on decrypt).
	const (
		srcKeyHex    = "0123456789ABCDEFFEDCBA9876543210"
		dstKeyHex    = "FEDCBA98765432100123456789ABCDEF"
		badParityHex = "00000000000000000000000000000000"
		srcZPK       = "U" + srcKeyHex
		dstZPK       = "U" + dstKeyHex
		accountNum12 = "456789012345"
		testPIN      = "4321"
	)

	iso0Enc := encryptTestPinBlock(t, srcKeyHex, testPIN, accountNum12, pinblock.ISO0)
	iso1Enc := encryptTestPinBlock(t, srcKeyHex, testPIN, "", pinblock.ISO1)
	iso3Enc := encryptTestPinBlock(t, srcKeyHex, testPIN, accountNum12, pinblock.ISO3)

	triple := dstKeyHex + srcKeyHex[:16]

	tests := []struct {
		name      string
		input     string
		wantDst   string
		dstFormat pinblock.PinBlockFormat
		dstKey    string
		wantPAN   string
		expErr    error
	}{
		{
			name: "ShortInput", input: "\x00",
			wantDst: "", dstFormat: 0, dstKey: "", wantPAN: "", expErr: errorcodes.Err15,
		},
		{
			name: "BadSrcScheme", input: "Z" + strings.Repeat("0", 50),
			wantDst: "", dstFormat: 0, dstKey: "", wantPAN: "", expErr: errorcodes.Err15,
		},
		{
			name: "MissingDestinationKey", input: srcZPK,
			wantDst: "", dstFormat: 0, dstKey: "", wantPAN: "", expErr: errorcodes.Err15,
		},
		{
			name: "ShortDestinationKey", input: srcZPK + "U1234",
			wantDst: "", dstFormat: 0, dstKey: "", wantPAN: "", expErr: errorcodes.Err15,
		},
		{
			name: "TruncatedAfterKeys", input: srcZPK + dstZPK + "12",
			wantDst: "", dstFormat: 0, dstKey: "", wantPAN: "", expErr: errorcodes.Err15,
		},
		{
			name: "BadSourceKeyParity", input: "U" + badParityHex + dstZPK + "12" + iso0Enc + "0101" + accountNum12,
			wantDst: "", dstFormat: 0, dstKey: "", wantPAN: "", expErr: errorcodes.Err10,
		},
		{
			name: "BadDestinationKeyParity", input: srcZPK + "U" + badParityHex + "12" + iso0Enc + "0101" + accountNum12,
			wantDst: "", dstFormat: 0, dstKey: "", wantPAN: "", expErr: errorcodes.Err11,
		},
		{
			name: "InvalidSourceFormat", input: srcZPK + dstZPK + "12" + iso0Enc + "9901" + accountNum12,
			wantDst: "", dstFormat: 0, dstKey: "", wantPAN: "", expErr: errorcodes.Err23,
		},
		{
			name: "InvalidDestinationFormat", input: srcZPK + dstZPK + "12" + iso0Enc + "0199" + accountNum12,
			wantDst: "", dstFormat: 0, dstKey: "", wantPAN: "", expErr: errorcodes.Err23,
		},
		{
			name: "MissingPANForISO0", input: srcZPK + dstZPK + "12" + iso0Enc + "0101",
			wantDst: "", dstFormat: 0, dstKey: "", wantPAN: "", expErr: errorcodes.Err15,
		},
		{
			name: "WrongSourceKey", input: dstZPK + dstZPK + "12" + iso0Enc + "0101" + accountNum12,
			wantDst: "", dstFormat: 0, dstKey: "", wantPAN: "", expErr: errorcodes.Err20,
		},
		{
			name: "ISO0ToISO0", input: srcZPK + dstZPK + "12" + iso0Enc + "0101" + accountNum12,
			wantDst: "01", dstFormat: pinblock.ISO0, dstKey: dstKeyHex, wantPAN: accountNum12, expErr: nil,
		},
		{
			name: "ISO0ToISO3", input: srcZPK + dstZPK + "12" + iso0Enc + "0147" + accountNum12,
			wantDst: "47", dstFormat: pinblock.ISO3, dstKey: dstKeyHex, wantPAN: accountNum12, expErr: nil,
		},
		{
			name: "ISO3ToISO0", input: srcZPK + dstZPK + "12" + iso3Enc + "4701" + accountNum12,
			wantDst: "01", dstFormat: pinblock.ISO0, dstKey: dstKeyHex, wantPAN: accountNum12, expErr: nil,
		},
		{
			name: "ISO1ToISO0", input: srcZPK + dstZPK + "12" + iso1Enc + "0501" + accountNum12,
			wantDst: "01", dstFormat: pinblock.ISO0, dstKey: dstKeyHex, wantPAN: accountNum12, expErr: nil,
		},
		{
			name: "TripleLengthDestination", input: srcZPK + "T" + triple + "12" + iso0Enc + "0101" + accountNum12,
			wantDst: "01", dstFormat: pinblock.ISO0, dstKey: triple, wantPAN: accountNum12, expErr: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			resp, err := ExecuteCC([]byte(test.input))
			if test.expErr != nil {
				if !errors.Is(err, test.expErr) {
					t.Fatalf("error = %v, want %v", err, test.expErr)
				}

				if resp != nil {
					t.Fatalf("expected nil response on error, got %q", string(resp))
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			checkCCResponse(t, resp, test.wantDst, test.dstKey, test.wantPAN, test.dstFormat, testPIN)
		})
	}
}

// checkCCResponse checks a successful CC response: "CD00" + PIN length + PIN block under
// dstKeyHex + destination format code, and that the block carries wantPIN.
func checkCCResponse(
	t *testing.T,
	resp []byte,
	wantDst, dstKeyHex, pan string,
	format pinblock.PinBlockFormat,
	wantPIN string,
) {
	t.Helper()

	const wantLen = 4 + 2 + 16 + 2
	if len(resp) != wantLen {
		t.Fatalf("response length = %d (%q), want %d", len(resp), string(resp), wantLen)
	}

	if string(resp[:6]) != "CD0004" {
		t.Errorf("header+len = %q, want CD0004", string(resp[:6]))
	}

	if string(resp[22:24]) != wantDst {
		t.Errorf("dst format = %q, want %q", string(resp[22:24]), wantDst)
	}

	if gotPIN := decryptTestPinBlock(t, dstKeyHex, string(resp[6:22]), pan, format); gotPIN != wantPIN {
		t.Errorf("translated PIN = %q, want %q", gotPIN, wantPIN)
	}
}

// TestExecuteCCPublishedISO0Vector checks the clear ISO 9564 format 0 block against the
// widely published example: PIN 1234 with PAN 43219876543210987 gives 0412AC89ABCDEF67.
func TestExecuteCCPublishedISO0Vector(t *testing.T) {
	t.Parallel()

	if err := SetupTestLMKProvider(); err != nil {
		t.Fatalf("Failed to setup test LMK provider: %v", err)
	}

	const (
		srcKeyHex  = "0123456789ABCDEFFEDCBA9876543210"
		dstKeyHex  = "FEDCBA98765432100123456789ABCDEF"
		clearBlock = "0412AC89ABCDEF67"
		account12  = "987654321098" // 12 right-most PAN digits excluding the check digit
	)

	srcKey, _ := hex.DecodeString(srcKeyHex)
	dstKey, _ := hex.DecodeString(dstKeyHex)
	plain, _ := hex.DecodeString(clearBlock)

	enc, err := cryptPinBlock(srcKey, plain, true)
	if err != nil {
		t.Fatalf("encrypt source block: %v", err)
	}

	input := "U" + srcKeyHex + "U" + dstKeyHex + "12" + strings.ToUpper(hex.EncodeToString(enc)) + "0101" + account12

	resp, err := ExecuteCC([]byte(input))
	if err != nil {
		t.Fatalf("ExecuteCC: %v", err)
	}

	out, err := hex.DecodeString(string(resp[6:22]))
	if err != nil {
		t.Fatalf("decode response block: %v", err)
	}

	got, err := cryptPinBlock(dstKey, out, false)
	if err != nil {
		t.Fatalf("decrypt destination block: %v", err)
	}

	if strings.ToUpper(hex.EncodeToString(got)) != clearBlock {
		t.Errorf("clear destination block = %X, want %s", got, clearBlock)
	}

	if string(resp[:6]) != "CD0004" || string(resp[22:]) != "01" {
		t.Errorf("response = %q, want CD0004…01", string(resp))
	}
}
