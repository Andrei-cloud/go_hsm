package pinblock

import (
	"errors"
	"fmt"
)

// ErrUnknownThalesFormat is returned when a Thales two-character PIN block format code is not recognized.
var ErrUnknownThalesFormat = errors.New("unknown thales pin block format code")

// FormatParamKind identifies the auxiliary parameter required to encode or decode a PIN block format.
type FormatParamKind int

const (
	// ParamNone indicates the format needs neither a PAN nor any other auxiliary parameter.
	ParamNone FormatParamKind = iota
	// ParamPAN indicates the format requires an account number (PAN, 12+ digits).
	ParamPAN
	// ParamDocutelPad indicates the Docutel format's 9-digit numeric padding string.
	ParamDocutelPad
	// ParamVisaUDK indicates the 16-hex-character Visa UDK (Thales format 41).
	ParamVisaUDK
	// ParamVisaOldPinUDK indicates the Visa old PIN + UDK pair (Thales format 42).
	ParamVisaOldPinUDK
)

// ThalesFormatInfo describes a supported Thales PIN block format code.
type ThalesFormatInfo struct {
	Code        string
	Format      PinBlockFormat
	Description string
}

// ParseThalesFormat maps a two-character Thales PIN block format code (e.g., "01", "05", "47")
// to its PinBlockFormat using SupportedThalesFormats as the single source of truth.
// Avoids package-level maps so TinyGo WASM plugins require no runtime map initialization.
func ParseThalesFormat(code string) (PinBlockFormat, error) {
	for _, info := range SupportedThalesFormats() {
		if info.Code == code {
			return info.Format, nil
		}
	}

	return 0, fmt.Errorf("%w: %s", ErrUnknownThalesFormat, code)
}

// ParamKind reports what auxiliary parameter f requires for encoding and decoding.
func (f PinBlockFormat) ParamKind() FormatParamKind {
	switch f {
	case ISO0, ISO3, ISO4, ANSIX98, VISA1, PLUSNETWORK, MASTERCARDPAYNOWPAYLATER:
		return ParamPAN
	case DOCUTEL:
		return ParamDocutelPad
	case VISANEWPINONLY:
		return ParamVisaUDK
	case VISANEWOLDIN:
		return ParamVisaOldPinUDK
	case ISO1, ISO2, ECI1, DIEBOLD, IBM3624, VISA2, VISA3, VISA4, NCR:
		return ParamNone
	default:
		return ParamNone
	}
}

// RequiresPAN reports whether f requires a PAN (account number) during encoding and decoding.
func (f PinBlockFormat) RequiresPAN() bool {
	return f.ParamKind() == ParamPAN
}

// SupportedThalesFormats returns the ordered list of Thales PIN block format codes
// and their human-readable descriptions.
func SupportedThalesFormats() []ThalesFormatInfo {
	return []ThalesFormatInfo{
		{Code: "01", Format: ISO0, Description: "ISO 9564-1 Format 0 (ANSI X9.8)"},
		{Code: "02", Format: DOCUTEL, Description: "Docutel Format"},
		{Code: "03", Format: IBM3624, Description: "Diebold/IBM 3624 Format"},
		{Code: "04", Format: PLUSNETWORK, Description: "PLUS Network Format"},
		{Code: "05", Format: ISO1, Description: "ISO 9564-1 Format 1"},
		{Code: "34", Format: ISO2, Description: "ISO 9564-1 Format 2"},
		{Code: "35", Format: MASTERCARDPAYNOWPAYLATER, Description: "Mastercard Pay Now & Pay Later Format"},
		{Code: "41", Format: VISANEWPINONLY, Description: "Visa PIN-only Change Format"},
		{Code: "42", Format: VISANEWOLDIN, Description: "Visa Old+New PIN Change Format"},
		{Code: "47", Format: ISO3, Description: "ISO 9564-1 Format 3"},
		{Code: "48", Format: ISO4, Description: "ISO 9564-1 Format 4"},
	}
}
