package logic

import (
	"errors"
	"strings"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/pinblock"
)

// IBM 3624 test data. The test LMK provider returns an "encrypted" key as the clear key.
const (
	ibmPinKeyHex   = "0123456789ABCDEFFEDCBA9876543210"
	ibmPVKHex      = "FEDCBA98765432100123456789ABCDEF"
	ibmBadParity   = "00000000000000000000000000000000"
	ibmAccount     = "456789012345"
	ibmDecTable    = "0123456789012345"
	ibmValidation  = "40000012345N"
	ibmPIN         = "4321"
	ibmCheckLength = "04"
)

// ibmTail is check length + account + decimalisation table + validation data.
func ibmTail(checkLen string) string {
	return checkLen + ibmAccount + ibmDecTable + ibmValidation
}

// bkOffset runs BK for pin and returns the 12-character offset it answers.
func bkOffset(t *testing.T, pin string) string {
	t.Helper()

	block := encryptTestPinBlock(t, ibmPinKeyHex, pin, ibmAccount, pinblock.ISO0)

	resp, err := ExecuteBK([]byte("002U" + ibmPinKeyHex + "U" + ibmPVKHex + block + "01" + ibmTail(ibmCheckLength)))
	if err != nil {
		t.Fatalf("BK: %v", err)
	}

	if len(resp) != 16 || string(resp[:4]) != "BL00" {
		t.Fatalf("BK response = %q, want BL00 + 12", string(resp))
	}

	return string(resp[4:])
}

func TestExecuteBK(t *testing.T) {
	t.Parallel()

	if err := SetupTestLMKProvider(); err != nil {
		t.Fatalf("setup: %v", err)
	}

	offset := bkOffset(t, ibmPIN)
	if strings.TrimRight(offset, "F") != offset[:4] || len(strings.TrimRight(offset, "F")) != 4 {
		t.Errorf("offset %q: want 4 digits padded with F", offset)
	}

	block := encryptTestPinBlock(t, ibmPinKeyHex, ibmPIN, ibmAccount, pinblock.ISO0)
	rest := block + "01" + ibmTail(ibmCheckLength)
	good := "U" + ibmPinKeyHex + "U" + ibmPVKHex + rest
	withTail := func(tail string) string { return "002" + strings.Replace(good, ibmTail("04"), tail, 1) }
	badDecTail := "04" + ibmAccount + "0000000000000000" + ibmValidation

	tests := []struct {
		name    string
		input   string
		wantErr error
	}{
		{name: "missing key type", input: "00", wantErr: errorcodes.Err15},
		{name: "bad key type", input: "003" + good, wantErr: errorcodes.Err15},
		{name: "PIN key parity", input: "002U" + ibmBadParity + "U" + ibmPVKHex + rest, wantErr: errorcodes.Err10},
		{name: "PVK parity", input: "002U" + ibmPinKeyHex + "U" + ibmBadParity + rest, wantErr: errorcodes.Err11},
		{name: "bad format", input: "002" + strings.Replace(good, block+"01", block+"99", 1), wantErr: errorcodes.Err23},
		{name: "check length too long for PIN", input: withTail(ibmTail("06")), wantErr: errorcodes.Err24},
		{name: "check length out of range", input: withTail(ibmTail("13")), wantErr: errorcodes.Err15},
		{name: "bad decimalisation table", input: withTail(badDecTail), wantErr: errorcodes.Err25},
		{name: "unexpected trailing data", input: "002" + good + "XY", wantErr: errorcodes.Err15},
		{name: "trailing LMK identifier", input: "002" + good + "%00", wantErr: nil},
		{name: "truncated", input: "002" + good[:len(good)-5], wantErr: errorcodes.Err15},
		{name: "ZPK key type", input: "001" + good, wantErr: nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			resp, err := ExecuteBK([]byte(test.input))
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("error = %v, want %v (resp %q)", err, test.wantErr, string(resp))
			}
		})
	}
}

func TestExecuteDAandEA(t *testing.T) {
	t.Parallel()

	if err := SetupTestLMKProvider(); err != nil {
		t.Fatalf("setup: %v", err)
	}

	offset := bkOffset(t, ibmPIN)
	block := encryptTestPinBlock(t, ibmPinKeyHex, ibmPIN, ibmAccount, pinblock.ISO0)
	wrong := encryptTestPinBlock(t, ibmPinKeyHex, "4322", ibmAccount, pinblock.ISO0)
	keys := "U" + ibmPinKeyHex + "U" + ibmPVKHex
	fields := "12" + block + "01" + ibmTail("04") + offset
	// Inputs assembled in pieces so the table rows below stay within the line limit.
	head := keys + "12" + block + "01"
	base := head + ibmTail("04")
	badDec := "04" + ibmAccount + "0000000000000000" + ibmValidation

	tests := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{name: "verifies", input: keys + "12" + block + "01" + ibmTail("04") + offset, want: "00", wantErr: nil},
		{name: "wrong PIN", input: keys + "12" + wrong + "01" + ibmTail("04") + offset, want: "01", wantErr: nil},
		{name: "wrong offset", input: keys + "12" + block + "01" + ibmTail("04") + "0000FFFFFFFF", want: "01", wantErr: nil},
		{name: "PIN key parity", input: "U" + ibmBadParity + "U" + ibmPVKHex + fields, want: "", wantErr: errorcodes.Err10},
		{name: "PVK parity", input: "U" + ibmPinKeyHex + "U" + ibmBadParity + fields, want: "", wantErr: errorcodes.Err11},
		{name: "missing offset", input: keys + "12" + block + "01" + ibmTail("04"), want: "", wantErr: errorcodes.Err15},
		{name: "bad format", input: keys + "12" + block + "99" + ibmTail("04") + offset, want: "", wantErr: errorcodes.Err23},
		{name: "check length longer than PIN", input: head + ibmTail("06") + offset, want: "", wantErr: errorcodes.Err24},
		{name: "bad decimalisation table", input: head + badDec + offset, want: "", wantErr: errorcodes.Err25},
		{name: "trailing LMK identifier", input: base + offset + "%00", want: "00", wantErr: nil},
		{name: "unexpected trailing data", input: base + offset + "ZZ", want: "", wantErr: errorcodes.Err15},
		{name: "short", input: keys + "12", want: "", wantErr: errorcodes.Err15},
	}

	for _, cmd := range []struct {
		code string
		exec func([]byte) ([]byte, error)
	}{{code: "DB", exec: ExecuteDA}, {code: "EB", exec: ExecuteEA}} {
		for _, test := range tests {
			t.Run(cmd.code+" "+test.name, func(t *testing.T) {
				t.Parallel()

				resp, err := cmd.exec([]byte(test.input))
				if !errors.Is(err, test.wantErr) {
					t.Fatalf("error = %v, want %v", err, test.wantErr)
				}

				if test.wantErr == nil && string(resp) != cmd.code+test.want {
					t.Errorf("response = %q, want %q", string(resp), cmd.code+test.want)
				}
			})
		}
	}
}

func TestIBMValidationBlock(t *testing.T) {
	t.Parallel()

	const account = "456789012345" // last five digits: 12345

	tests := []struct {
		name       string
		validation string
		want       string
		wantErr    bool
	}{
		{name: "N at the end", validation: "40000012345N", want: "4000001234512345"},
		{name: "N in the middle", validation: "4000N0123456", want: "4000123450123456"},
		{name: "no N", validation: "012345678901", wantErr: true},
		{name: "two Ns", validation: "0123456789NN", wantErr: true},
		{name: "non-hex digit", validation: "0123456789GN", wantErr: true},
	}

	for _, test := range tests {
		got, err := ibmValidationBlock(test.validation, account)
		if (err != nil) != test.wantErr {
			t.Errorf("%s: error = %v, wantErr %v", test.name, err, test.wantErr)

			continue
		}

		if !test.wantErr && got != test.want {
			t.Errorf("%s: ibmValidationBlock(%q) = %q, want %q", test.name, test.validation, got, test.want)
		}
	}
}
