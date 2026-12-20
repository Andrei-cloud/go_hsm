package logic

import (
	"encoding/hex"
	"strings"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
)

// ExecuteM6 generates a MAC over a message under a TAK (003), ZAK (008), or Key Block (FFF)
// with ISO/IEC 9797-1 algorithm 1 or 3. The request is the mode flag, input format flag,
// MAC size, MAC algorithm, padding method, key type, MAC key under LMK, message length (4H),
// message block, and optional '%' + LMK identifier. The response is "M7" + "00" + the MAC in
// hex (8 or 16 digits).
func ExecuteM6(input []byte) ([]byte, error) {
	logInfo("M6: generating MAC")

	req, err := parseMACRequest("M6", "CG", input)
	if err != nil {
		return nil, err
	}

	lmkID, tail, err := parseOptionalLMKID("M6", req.rest)
	if err != nil {
		return nil, err
	}

	if len(tail) > 0 {
		logError("M6: unexpected trailing data")

		return nil, errorcodes.Err15
	}

	if _, _, err := validateLMKContext("M6", lmkID, req.lmkKey); err != nil {
		return nil, err
	}

	mac, err := req.mac()
	if err != nil {
		logError("M6: MAC calculation failed")

		return nil, err
	}

	resp := []byte("M700")
	resp = append(resp, strings.ToUpper(hex.EncodeToString(mac))...)

	return resp, nil
}
