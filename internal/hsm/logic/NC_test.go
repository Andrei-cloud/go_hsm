package logic

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
)

func TestExecuteNC(t *testing.T) {
	if err := SetupTestLMKProvider(); err != nil {
		t.Fatalf("failed to setup test LMK provider: %v", err)
	}

	testCases := []struct {
		name            string
		input           []byte
		firmwareVersion func() (string, error)
		wantVersion     string
		wantErr         error
	}{
		{
			name:            "unexpected input payload",
			input:           []byte{1, 2, 3},
			firmwareVersion: nil,
			wantVersion:     "",
			wantErr:         errorcodes.Err15,
		},
		{
			name:            "successful diagnostics with empty payload",
			input:           nil,
			firmwareVersion: nil,
			wantVersion:     testFirmwareVersion,
			wantErr:         nil,
		},
		{
			name:            "successful diagnostics with empty slice",
			input:           []byte{},
			firmwareVersion: nil,
			wantVersion:     testFirmwareVersion,
			wantErr:         nil,
		},
		{
			name:  "host firmware version failure",
			input: nil,
			firmwareVersion: func() (string, error) {
				return "", errors.New("host unavailable")
			},
			wantVersion: "",
			wantErr:     errorcodes.Err68,
		},
		{
			name:  "empty firmware version",
			input: nil,
			firmwareVersion: func() (string, error) {
				return "", nil
			},
			wantVersion: "",
			wantErr:     errorcodes.Err68,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.firmwareVersion != nil {
				orig := GetLMKProvider()
				custom := orig
				custom.FirmwareVersion = tc.firmwareVersion
				SetLMKProvider(custom)
				t.Cleanup(func() { SetLMKProvider(orig) })
			}

			resp, err := ExecuteNC(tc.input)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			wantLen := ncResponseHeaderLen + ncKCVHexLen + len(tc.wantVersion)
			if len(resp) != wantLen {
				t.Fatalf("response length = %d, want %d (%q)", len(resp), wantLen, string(resp))
			}

			if string(resp[:4]) != "ND00" {
				t.Errorf("prefix = %q, want ND00", string(resp[:4]))
			}

			if _, hexErr := hex.DecodeString(string(resp[4:20])); hexErr != nil {
				t.Errorf("invalid KCV hex %q: %v", string(resp[4:20]), hexErr)
			}

			if got := string(resp[20:]); got != tc.wantVersion {
				t.Errorf("firmware version = %q, want %q", got, tc.wantVersion)
			}
		})
	}
}
