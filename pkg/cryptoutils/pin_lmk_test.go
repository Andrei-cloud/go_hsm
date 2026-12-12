package cryptoutils

import (
	"crypto/des" //nolint:gosec // The variant LMK is a TDES key.
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const pinLMKTestKeyHex = "20202020202020203131313131313131" // default test LMK pair 02-03

// referencePINUnderLMK follows the documented encoding step by step, independently
// of the code under test.
func referencePINUnderLMK(t *testing.T, pin, account string) string {
	t.Helper()

	key, _ := hex.DecodeString(pinLMKTestKeyHex + pinLMKTestKeyHex[:16])

	block, err := des.NewTripleDESCipher(key) //nolint:gosec // see above
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}

	enc := func(h string) string {
		in, _ := hex.DecodeString(h)
		out := make([]byte, 8)
		block.Encrypt(out, in)

		var digits strings.Builder

		for _, c := range strings.ToUpper(hex.EncodeToString(out)) {
			digits.WriteByte(byte('0' + strings.IndexRune("0123456789ABCDEF", c)%10))
		}

		return digits.String()
	}

	accField := "0000" + account
	pinField := fmt.Sprintf("%02d%s", len(pin), pin)
	pinField += strings.Repeat("F", 16-len(pinField))

	a, _ := hex.DecodeString(accField)
	xored, _ := hex.DecodeString(pinField)

	for i := range xored {
		xored[i] ^= a[i]
	}

	stream := enc(accField)
	plain := pin + enc(strings.ToUpper(hex.EncodeToString(xored)))[:1]

	var out strings.Builder
	for i := range plain {
		out.WriteByte('0' + (plain[i]-'0'+stream[i]-'0')%10)
	}

	return out.String()
}

func TestPINUnderLMKRoundTrip(t *testing.T) {
	t.Parallel()

	key, _ := hex.DecodeString(pinLMKTestKeyHex)

	tests := []struct {
		name    string
		pin     string
		account string
	}{
		{name: "four digits", pin: "1234", account: "400000123456"},
		{name: "six digits", pin: "908172", account: "987654321098"},
		{name: "twelve digits", pin: "000000000000", account: "000000000000"},
		{name: "leading zeros", pin: "0007", account: "123456789012"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			enc, err := EncryptPINUnderLMK(key, test.pin, test.account)
			if err != nil {
				t.Fatalf("encrypt: %v", err)
			}

			if len(enc) != len(test.pin)+1 {
				t.Errorf("encrypted PIN %q: want %d digits", enc, len(test.pin)+1)
			}

			if want := referencePINUnderLMK(t, test.pin, test.account); enc != want {
				t.Errorf("encrypted PIN = %s, reference %s", enc, want)
			}

			pin, err := DecryptPINUnderLMK(key, enc, test.account)
			if err != nil || pin != test.pin {
				t.Fatalf("decrypt = %q, %v; want %q", pin, err, test.pin)
			}
		})
	}
}

func TestPINUnderLMKErrors(t *testing.T) {
	t.Parallel()

	key, _ := hex.DecodeString(pinLMKTestKeyHex)

	enc, err := EncryptPINUnderLMK(key, "1234", "400000123456")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	const acct = "400000123456"

	tests := []struct {
		name    string
		encrypt bool
		value   string
		account string
		wantErr error
	}{
		{name: "short PIN", encrypt: true, value: "123", account: "400000123456", wantErr: ErrPINUnderLMKLength},
		{name: "long PIN", encrypt: true, value: "1234567890123", account: "400000123456", wantErr: ErrPINUnderLMKLength},
		{name: "PIN not digits", encrypt: true, value: "12A4", account: "400000123456", wantErr: ErrPINUnderLMKLength},
		{name: "short account", encrypt: true, value: "1234", account: "4000001234", wantErr: ErrPINUnderLMKAccount},
		{name: "other account", encrypt: false, value: enc, account: "400000123457", wantErr: ErrPINUnderLMKInvalid},
		{name: "tampered value", encrypt: false, value: tamper(enc), account: "400000123456", wantErr: ErrPINUnderLMKInvalid},
		{name: "encrypted PIN too short", encrypt: false, value: "1234", account: acct, wantErr: ErrPINUnderLMKLength},
		{name: "encrypted PIN not digits", encrypt: false, value: "1234F", account: acct, wantErr: ErrPINUnderLMKInvalid},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var gotErr error
			if test.encrypt {
				_, gotErr = EncryptPINUnderLMK(key, test.value, test.account)
			} else {
				_, gotErr = DecryptPINUnderLMK(key, test.value, test.account)
			}

			if !errors.Is(gotErr, test.wantErr) {
				t.Errorf("error = %v, want %v", gotErr, test.wantErr)
			}
		})
	}
}

// tamper changes the first digit of an encrypted PIN.
func tamper(enc string) string {
	return string('0'+(enc[0]-'0'+1)%10) + enc[1:]
}
