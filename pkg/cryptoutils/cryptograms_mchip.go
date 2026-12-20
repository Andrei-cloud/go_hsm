package cryptoutils

import (
	"errors"
	"fmt"
	"slices"
)

const (
	mchipATCLength = 2
	mchipUNLength  = 4
)

var (
	errInvalidATCLength = errors.New("invalid ATC length: must be 2 bytes")
	errInvalidUNLength  = errors.New("invalid UN length: must be 4 bytes")
)

// GenerateARQCMChip computes the 8-byte ARQC for Mastercard M/Chip (CVN 0x10/0x11,
// payShield KQ Scheme ID '1') using EMV Option A UDK derivation and Mastercard
// Proprietary Session Key Derivation (r = ATC || 0x00 || 0x00 || UN).
// Data is padded with ISO/IEC 9797-1 Method 1 (leaving 8-byte-multiple blocks untouched)
// and MACed with ISO/IEC 9797-1 Algorithm 3 (3DES Retail MAC) under the derived session key.
func GenerateARQCMChip(issMKAC, data, atc, unpredictableNum []byte, pan, psn string) ([]byte, error) {
	if len(atc) != mchipATCLength {
		return nil, fmt.Errorf("%w: got %d", errInvalidATCLength, len(atc))
	}

	if len(unpredictableNum) != mchipUNLength {
		return nil, fmt.Errorf("%w: got %d", errInvalidUNLength, len(unpredictableNum))
	}

	// 1. Derive ICC Master Key AC using EMV Option A (3DES).
	iccMKAC, err := DeriveICCKey(issMKAC, pan, psn, ICC_KEY_DERIVATION_OPTION_A)
	if err != nil {
		return nil, err
	}

	// 2. Derive Mastercard Proprietary Session Key:
	// SK_L = 3DES_UDK(ATC || 0xF0 || 0x00 || UN), SK_R = 3DES_UDK(ATC || 0x0F || 0x00 || UN).
	divers := slices.Concat(atc, []byte{0x00, 0x00}, unpredictableNum)

	skAC, err := DeriveSessionKey(iccMKAC, divers)
	if err != nil {
		return nil, err
	}

	// 3. Apply ISO/IEC 9797-1 Method 1 padding (leaves 8-byte-multiple inputs untouched).
	padded := padISO9797Method1(data, ARQC_ARPC_LENGTH)

	// 4. Compute ISO/IEC 9797-1 Algorithm 3 Retail MAC under skAC.
	out, err := CalculateMAC(padded, skAC, ARQC_ARPC_LENGTH, TRIPLE_DES_MODE)
	if err != nil {
		return nil, err
	}

	return out[len(out)-ARQC_ARPC_LENGTH:], nil
}
