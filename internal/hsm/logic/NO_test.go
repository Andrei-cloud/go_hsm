package logic

import (
	"errors"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
)

func TestExecuteNO(t *testing.T) {
	if err := SetupTestLMKProvider(); err != nil {
		t.Fatalf("failed to setup test LMK provider: %v", err)
	}

	testCases := []struct {
		name            string
		input           []byte
		firmwareVersion func() (string, error)
		want            string
		wantErr         error
	}{
		{
			name: "empty request is mode 00", input: nil, firmwareVersion: nil,
			want: "NP003164" + testFirmwareVersion + "00000", wantErr: nil,
		},
		{
			name: "mode 00", input: []byte("00"), firmwareVersion: nil,
			want: "NP003164" + testFirmwareVersion + "00000", wantErr: nil,
		},
		{
			name: "short firmware version is padded", input: []byte("00"),
			firmwareVersion: func() (string, error) { return "1.2", nil },
			want:            "NP003164" + "1.2      " + "00000", wantErr: nil,
		},
		{
			name: "long firmware version is cut", input: []byte("00"),
			firmwareVersion: func() (string, error) { return "1500-0021-extra", nil },
			want:            "NP003164" + "1500-0021" + "00000", wantErr: nil,
		},
		{name: "unsupported mode", input: []byte("01"), firmwareVersion: nil, want: "", wantErr: errorcodes.Err15},
		{name: "bad length", input: []byte("0"), firmwareVersion: nil, want: "", wantErr: errorcodes.Err15},
		{
			name: "host firmware version failure", input: nil,
			firmwareVersion: func() (string, error) { return "", errors.New("host unavailable") },
			want:            "", wantErr: errorcodes.Err68,
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			if test.firmwareVersion != nil {
				orig := GetLMKProvider()
				custom := orig
				custom.FirmwareVersion = test.firmwareVersion
				SetLMKProvider(custom)
				t.Cleanup(func() { SetLMKProvider(orig) })
			}

			resp, err := ExecuteNO(test.input)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("error = %v, want %v", err, test.wantErr)
			}

			if string(resp) != test.want {
				t.Errorf("response = %q, want %q", string(resp), test.want)
			}
		})
	}
}
