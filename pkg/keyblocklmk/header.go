package keyblocklmk

import (
	"errors"
	"fmt"
	"strconv"
)

const (
	// KeyBlockScheme is the Thales key block scheme tag ('S').
	KeyBlockScheme byte = 'S'
	// HeaderSize is the fixed 16-byte length of a Thales key block header.
	HeaderSize = 16
	// VersionTDES is the Thales key block version protected by a 3-DES key block LMK.
	VersionTDES byte = '0'
	// VersionAES is the Thales key block version protected by an AES key block LMK.
	VersionAES byte = '1'

	decimalBase     = 10
	twoCharFieldLen = 2
	maxTwoDigitVal  = 99
	maxBlockLenVal  = 9999
	minPrintableASC = 0x20
	maxPrintableASC = 0x7E
)

var (
	// ErrKeyBlockFormat is returned when a key block or header violates the Thales 'S' wire format.
	ErrKeyBlockFormat = errors.New("key block format error")
	// ErrMACVerificationFailed is returned when MAC verification fails during key block unwrapping.
	ErrMACVerificationFailed = errors.New("mac verification failed")
)

// Header represents the 16-byte Key Block Header for Thales 'S' format.
type Header struct {
	Version        byte   // Key Block Version ID (byte 0: '0' for 3-DES, '1' for AES).
	KeyUsage       string // 2-byte usage code (bytes 5-6).
	Algorithm      byte   // Algorithm character (byte 7).
	ModeOfUse      byte   // Mode of use (byte 8).
	KeyVersionNum  string // 2-digit key version number (bytes 9-10).
	Exportability  byte   // Exportability (byte 11).
	OptionalBlocks byte   // Number of optional header blocks (bytes 12-13: 0-99).
	KeyContext     byte   // LMK identifier (bytes 14-15: 0-99).
}

// LMKID returns the 2-digit ASCII LMK identifier encoded in KeyContext.
func (h Header) LMKID() string {
	return fmt.Sprintf("%02d", h.KeyContext)
}

// MarshalBytes serializes the Header into its 16-byte ASCII representation with blockLen in bytes 1-4.
func (h Header) MarshalBytes(blockLen int) ([]byte, error) {
	if err := h.validate(blockLen); err != nil {
		return nil, err
	}

	buf := make([]byte, HeaderSize)
	buf[0] = h.Version
	copy(buf[1:5], fmt.Sprintf("%04d", blockLen))
	copy(buf[5:7], h.KeyUsage)
	buf[7] = h.Algorithm
	buf[8] = h.ModeOfUse
	copy(buf[9:11], h.KeyVersionNum)
	buf[11] = h.Exportability
	buf[12] = '0' + (h.OptionalBlocks / decimalBase)
	buf[13] = '0' + (h.OptionalBlocks % decimalBase)
	buf[14] = '0' + (h.KeyContext / decimalBase)
	buf[15] = '0' + (h.KeyContext % decimalBase)

	return buf, nil
}

func (h Header) validate(blockLen int) error {
	if len(h.KeyUsage) != twoCharFieldLen || len(h.KeyVersionNum) != twoCharFieldLen {
		return fmt.Errorf("%w: key usage and key version number must be 2 characters each", ErrKeyBlockFormat)
	}

	if h.OptionalBlocks > maxTwoDigitVal {
		return fmt.Errorf("%w: optional block count %d exceeds %d", ErrKeyBlockFormat, h.OptionalBlocks, maxTwoDigitVal)
	}

	if h.KeyContext > maxTwoDigitVal {
		return fmt.Errorf("%w: LMK identifier %d exceeds %d", ErrKeyBlockFormat, h.KeyContext, maxTwoDigitVal)
	}

	if blockLen < 0 || blockLen > maxBlockLenVal {
		return fmt.Errorf("%w: block length %d out of range", ErrKeyBlockFormat, blockLen)
	}

	fields := []byte{
		h.Version,
		h.KeyUsage[0], h.KeyUsage[1],
		h.Algorithm,
		h.ModeOfUse,
		h.KeyVersionNum[0], h.KeyVersionNum[1],
		h.Exportability,
	}
	for _, ch := range fields {
		if ch < minPrintableASC || ch > maxPrintableASC {
			return fmt.Errorf("%w: non-printable header byte 0x%02x", ErrKeyBlockFormat, ch)
		}
	}

	return nil
}

// ParseHeader parses a 16-byte ASCII Thales key block header and returns the Header and declared block length.
func ParseHeader(data []byte) (Header, int, error) {
	if len(data) != HeaderSize {
		return Header{}, 0, fmt.Errorf("%w: header must be %d bytes, got %d", ErrKeyBlockFormat, HeaderSize, len(data))
	}

	for _, ch := range data {
		if ch < minPrintableASC || ch > maxPrintableASC {
			return Header{}, 0, fmt.Errorf("%w: non-printable header byte 0x%02x", ErrKeyBlockFormat, ch)
		}
	}

	blockLen, err := parseDecimalField(data[1:5], "key block length")
	if err != nil {
		return Header{}, 0, err
	}

	optBlocks, err := parseDecimalField(data[12:14], "optional block count")
	if err != nil {
		return Header{}, 0, err
	}

	lmkID, err := parseDecimalField(data[14:16], "LMK identifier")
	if err != nil {
		return Header{}, 0, err
	}

	hdr := Header{
		Version:        data[0],
		KeyUsage:       string(data[5:7]),
		Algorithm:      data[7],
		ModeOfUse:      data[8],
		KeyVersionNum:  string(data[9:11]),
		Exportability:  data[11],
		OptionalBlocks: byte(optBlocks), //nolint:gosec // parseDecimalField bounds 2 digits to 0..99.
		KeyContext:     byte(lmkID),     //nolint:gosec // parseDecimalField bounds 2 digits to 0..99.
	}

	return hdr, blockLen, nil
}

func parseDecimalField(field []byte, name string) (int, error) {
	for _, ch := range field {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("%w: invalid %s %q", ErrKeyBlockFormat, name, string(field))
		}
	}

	val, err := strconv.Atoi(string(field))
	if err != nil {
		return 0, fmt.Errorf("%w: invalid %s %q", ErrKeyBlockFormat, name, string(field))
	}

	return val, nil
}
