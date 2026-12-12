package pb

import (
	"bytes"
	"strings"
	"testing"
)

func TestPinBlockCreateAndExtract(t *testing.T) {
	t.Parallel()

	cmd, err := NewPinBlockCommand()
	if err != nil {
		t.Fatalf("NewPinBlockCommand() error = %v", err)
	}

	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"create", "--pin", "1234", "--pan", "4111111111111111", "--format", "01"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("create failed: %v", err)
	}

	parts := strings.Split(strings.TrimSpace(out.String()), ": ")
	if len(parts) != 2 || len(parts[1]) != 16 {
		t.Fatalf("unexpected create output: %q", out.String())
	}

	block := parts[1]

	extractCmd, err := NewPinBlockCommand()
	if err != nil {
		t.Fatalf("NewPinBlockCommand() error = %v", err)
	}

	var extractOut bytes.Buffer
	extractCmd.SetOut(&extractOut)
	extractCmd.SetArgs([]string{"extract", "--pinblock", block, "--pan", "4111111111111111", "--format", "01"})

	if err := extractCmd.Execute(); err != nil {
		t.Fatalf("extract failed: %v", err)
	}

	if !strings.Contains(extractOut.String(), "1234") {
		t.Fatalf("expected extracted PIN 1234 in %q", extractOut.String())
	}
}

func TestPinBlockFormats(t *testing.T) {
	t.Parallel()

	cmd, err := NewPinBlockCommand()
	if err != nil {
		t.Fatalf("NewPinBlockCommand() error = %v", err)
	}

	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"formats"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("formats failed: %v", err)
	}

	got := out.String()
	for _, code := range []string{"01", "03", "05", "34", "47"} {
		if !strings.Contains(got, code) {
			t.Errorf("expected format code %s in output:\n%s", code, got)
		}
	}
}
