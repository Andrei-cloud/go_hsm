package pinblock

import (
	"errors"
	"testing"
)

func TestParseThalesFormat(t *testing.T) {
	t.Parallel()

	tests := []struct {
		code      string
		wantFmt   PinBlockFormat
		wantParam FormatParamKind
		wantErr   bool
	}{
		{code: "01", wantFmt: ISO0, wantParam: ParamPAN, wantErr: false},
		{code: "02", wantFmt: DOCUTEL, wantParam: ParamDocutelPad, wantErr: false},
		{code: "03", wantFmt: IBM3624, wantParam: ParamNone, wantErr: false},
		{code: "04", wantFmt: PLUSNETWORK, wantParam: ParamPAN, wantErr: false},
		{code: "05", wantFmt: ISO1, wantParam: ParamNone, wantErr: false},
		{code: "34", wantFmt: ISO2, wantParam: ParamNone, wantErr: false},
		{code: "35", wantFmt: MASTERCARDPAYNOWPAYLATER, wantParam: ParamPAN, wantErr: false},
		{code: "41", wantFmt: VISANEWPINONLY, wantParam: ParamVisaUDK, wantErr: false},
		{code: "42", wantFmt: VISANEWOLDIN, wantParam: ParamVisaOldPinUDK, wantErr: false},
		{code: "47", wantFmt: ISO3, wantParam: ParamPAN, wantErr: false},
		{code: "48", wantFmt: ISO4, wantParam: ParamPAN, wantErr: false},
		{code: "99", wantFmt: 0, wantParam: ParamNone, wantErr: true},
		{code: "", wantFmt: 0, wantParam: ParamNone, wantErr: true},
	}

	for _, testCase := range tests {
		t.Run("code_"+testCase.code, func(t *testing.T) {
			t.Parallel()

			got, err := ParseThalesFormat(testCase.code)
			if testCase.wantErr {
				if !errors.Is(err, ErrUnknownThalesFormat) {
					t.Fatalf("ParseThalesFormat(%q) error = %v, want ErrUnknownThalesFormat", testCase.code, err)
				}

				return
			}

			if err != nil {
				t.Fatalf("ParseThalesFormat(%q) unexpected error: %v", testCase.code, err)
			}

			if got != testCase.wantFmt {
				t.Errorf("ParseThalesFormat(%q) = %v, want %v", testCase.code, got, testCase.wantFmt)
			}

			if got.ParamKind() != testCase.wantParam {
				t.Errorf("format %v ParamKind() = %v, want %v", got, got.ParamKind(), testCase.wantParam)
			}

			if got.RequiresPAN() != (testCase.wantParam == ParamPAN) {
				t.Errorf("format %v RequiresPAN() = %v, want %v", got, got.RequiresPAN(), testCase.wantParam == ParamPAN)
			}
		})
	}
}

func TestEncodeDecodeISO2PublicInterface(t *testing.T) {
	t.Parallel()

	for _, pin := range []string{"1234", "123456", "123456789012"} {
		t.Run("pin_"+pin, func(t *testing.T) {
			t.Parallel()

			encoded, err := EncodePinBlock(pin, "", ISO2)
			if err != nil {
				t.Fatalf("EncodePinBlock(ISO2) error = %v", err)
			}

			if len(encoded) != 16 {
				t.Fatalf("encoded ISO2 length = %d (%q), want 16", len(encoded), encoded)
			}

			decoded, err := DecodePinBlock(encoded, "", ISO2)
			if err != nil {
				t.Fatalf("DecodePinBlock(ISO2) error = %v", err)
			}

			if decoded != pin {
				t.Fatalf("decoded = %q, want %q", decoded, pin)
			}
		})
	}
}

func TestSupportedThalesFormats(t *testing.T) {
	t.Parallel()

	formats := SupportedThalesFormats()
	if len(formats) != 11 {
		t.Fatalf("SupportedThalesFormats() count = %d, want 11", len(formats))
	}

	for _, info := range formats {
		parsed, err := ParseThalesFormat(info.Code)
		if err != nil {
			t.Errorf("SupportedThalesFormats() entry %q failed ParseThalesFormat: %v", info.Code, err)
		}

		if parsed != info.Format {
			t.Errorf("entry %q format mismatch: %v vs %v", info.Code, parsed, info.Format)
		}

		if info.Description == "" {
			t.Errorf("entry %q has empty description", info.Code)
		}
	}
}
