package cryptoutils

import (
	"crypto/des" //nolint:gosec // IBM 3624 uses TDES.
	"encoding/hex"
	"strings"
	"testing"
)

// referenceIntermediate computes the intermediate PIN step by step from the IBM
// description (encipher, then decimalise each hex digit), independently of the code
// under test.
func referenceIntermediate(t *testing.T, keyHex, validation, decTable string) string {
	t.Helper()

	key, _ := hex.DecodeString(keyHex)
	if len(key) == 16 {
		key = append(key, key[:8]...)
	}

	block, err := des.NewTripleDESCipher(key) //nolint:gosec // IBM 3624 uses TDES.
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}

	in, _ := hex.DecodeString(validation)
	out := make([]byte, 8)
	block.Encrypt(out, in)

	var digits strings.Builder

	for _, c := range strings.ToUpper(hex.EncodeToString(out)) {
		v := strings.IndexRune("0123456789ABCDEF", c)
		digits.WriteByte(decTable[v])
	}

	return digits.String()
}

func TestIBM3624IntermediatePIN(t *testing.T) {
	t.Parallel()

	const (
		pvkHex   = "0123456789ABCDEFFEDCBA9876543210"
		decTable = "0123456789012345"
	)

	pvk, _ := hex.DecodeString(pvkHex)

	tests := []struct {
		name       string
		validation string
		decTable   string
		wantErr    bool
	}{
		{name: "account-style validation data", validation: "4000001234FFFFFF", decTable: decTable, wantErr: false},
		{name: "all zero validation data", validation: "0000000000000000", decTable: decTable, wantErr: false},
		{name: "other decimalisation table", validation: "1234567890123456", decTable: "9876543210987654", wantErr: false},
		{name: "short validation data", validation: "1234", decTable: decTable, wantErr: true},
		{name: "validation data not hex", validation: "ZZZZZZZZZZZZZZZZ", decTable: decTable, wantErr: true},
		{name: "short table", validation: "0000000000000000", decTable: "0123", wantErr: true},
		{name: "table not decimal", validation: "0000000000000000", decTable: "0123456789ABCDEF", wantErr: true},
		{name: "table too few distinct digits", validation: "0000000000000000", decTable: "0000111122223333", wantErr: true},
		{name: "table digit repeats too often", validation: "0000000000000000", decTable: "0000011234567890", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := IBM3624IntermediatePIN(pvk, test.validation, test.decTable)
			if (err != nil) != test.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, test.wantErr)
			}

			if test.wantErr {
				return
			}

			if want := referenceIntermediate(t, pvkHex, test.validation, test.decTable); got != want {
				t.Errorf("intermediate PIN = %s, want %s", got, want)
			}
		})
	}
}

func TestIBM3624OffsetAndVerify(t *testing.T) {
	t.Parallel()

	const intermediate = "8402736912345678"

	tests := []struct {
		name       string
		pin        string
		wantOffset string
	}{
		// 1234 - 8402 digit-wise mod 10 = 3832
		{name: "four digits", pin: "1234", wantOffset: "3832"},
		// 000000 - 840273 = 260837
		{name: "six digits", pin: "000000", wantOffset: "260837"},
		// natural PIN as the PIN gives an all-zero offset
		{name: "natural PIN", pin: "8402", wantOffset: "0000"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			offset, err := IBM3624Offset(test.pin, intermediate)
			if err != nil {
				t.Fatalf("IBM3624Offset: %v", err)
			}

			if offset != test.wantOffset {
				t.Fatalf("offset = %s, want %s", offset, test.wantOffset)
			}

			for checkLen := 1; checkLen <= len(test.pin); checkLen++ {
				ok, err := IBM3624VerifyOffset(test.pin, offset, intermediate, checkLen)
				if err != nil || !ok {
					t.Fatalf("verify(check %d) = %v, %v; want true", checkLen, ok, err)
				}
			}
		})
	}
}

func TestIBM3624VerifyOffsetRules(t *testing.T) {
	t.Parallel()

	const intermediate = "8402736912345678"

	tests := []struct {
		name     string
		pin      string
		offset   string
		checkLen int
		want     bool
		wantErr  bool
	}{
		{name: "matches", pin: "1234", offset: "3832", checkLen: 4, want: true, wantErr: false},
		{name: "wrong last digit", pin: "1235", offset: "3832", checkLen: 4, want: false, wantErr: false},
		// only the rightmost check-length digits are compared
		{name: "first digit outside the check", pin: "9234", offset: "3832", checkLen: 3, want: true, wantErr: false},
		{name: "first digit inside the check", pin: "9234", offset: "3832", checkLen: 4, want: false, wantErr: false},
		{name: "offset length differs from PIN", pin: "12345", offset: "3832", checkLen: 4, want: false, wantErr: false},
		{name: "PIN shorter than check length", pin: "123", offset: "383", checkLen: 4, want: false, wantErr: false},
		{name: "non-digit PIN", pin: "12A4", offset: "3832", checkLen: 4, want: false, wantErr: true},
		{name: "check length zero", pin: "1234", offset: "3832", checkLen: 0, want: false, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := IBM3624VerifyOffset(test.pin, test.offset, intermediate, test.checkLen)
			if (err != nil) != test.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, test.wantErr)
			}

			if got != test.want {
				t.Errorf("verify = %v, want %v", got, test.want)
			}
		})
	}
}

func TestIBM3624GoldenVector(t *testing.T) {
	t.Parallel()

	// Published FIPS DES known-answer: key 133457799BBCDFF1 enciphers 0123456789ABCDEF to
	// 85E813540F0AB405; decimalised under 0123456789012345 that is 8548135405001405, so PIN
	// 1234 has offset 3796. The key is doubled so TDES reduces to that single-DES vector.
	pvk, err := hex.DecodeString("133457799BBCDFF1133457799BBCDFF1")
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}

	const (
		validation   = "0123456789ABCDEF"
		decTable     = "0123456789012345"
		wantIntermed = "8548135405001405"
		wantOffset   = "3796"
	)

	intermediate, err := IBM3624IntermediatePIN(pvk, validation, decTable)
	if err != nil {
		t.Fatalf("IBM3624IntermediatePIN: %v", err)
	}

	if intermediate != wantIntermed {
		t.Fatalf("intermediate = %s, want %s", intermediate, wantIntermed)
	}

	offset, err := IBM3624Offset("1234", intermediate)
	if err != nil {
		t.Fatalf("IBM3624Offset: %v", err)
	}

	if offset != wantOffset {
		t.Errorf("offset = %s, want %s", offset, wantOffset)
	}

	ok, err := IBM3624VerifyOffset("1234", wantOffset, intermediate, len("1234"))
	if err != nil || !ok {
		t.Errorf("verify = %v, %v; want true", ok, err)
	}
}
