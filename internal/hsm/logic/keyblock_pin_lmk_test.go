package logic

import (
	"encoding/hex"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/pinblock"
	"github.com/stretchr/testify/require"
)

func TestExecuteJC_JE_JG_KeyBlockLMK(t *testing.T) {
	t.Parallel()
	require.NoError(t, SetupTestLMKProvider())

	clearKey, err := hex.DecodeString(jPinKeyHex)
	require.NoError(t, err)

	tpkBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "71", Algorithm: 'T', ModeOfUse: 'D'}, clearKey, "01")
	zpkDecBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "72", Algorithm: 'T', ModeOfUse: 'D'}, clearKey, "01")
	zpkEncBlock := mustWrapTestKeyBlock(t, KeyBlockHeader{KeyUsage: "72", Algorithm: 'T', ModeOfUse: 'E'}, clearKey, "01")

	srcBlock := encryptTestPinBlock(t, jPinKeyHex, jPIN, jAccount, pinblock.ISO0)

	// JC: TPK ('S') -> AES Key-Block PIN under LMK ('J' + 32H).
	jcReq := append(append([]byte(nil), tpkBlock...), []byte(srcBlock+jFormatISO0+jAccount+"%01")...)
	jcResp, err := ExecuteJC(jcReq)
	require.NoError(t, err)
	require.Equal(t, "JD00", string(jcResp[:4]))

	encPINJC := string(jcResp[4:])
	require.Len(t, encPINJC, 33)
	require.Equal(t, byte('J'), encPINJC[0])

	// JE: ZPK ('S') -> same 'J' + 32H encrypted PIN.
	jeReq := append(append([]byte(nil), zpkDecBlock...), []byte(srcBlock+jFormatISO0+jAccount+"%01")...)
	jeResp, err := ExecuteJE(jeReq)
	require.NoError(t, err)
	require.Equal(t, "JF00"+encPINJC, string(jeResp))

	// JG: 'J' + 32H -> PIN block under ZPK ('S', mode E).
	jgReq := append(append([]byte(nil), zpkEncBlock...), []byte("47"+jAccount+encPINJC+"%01")...)
	jgResp, err := ExecuteJG(jgReq)
	require.NoError(t, err)
	require.Equal(t, "JH00", string(jgResp[:4]))
	require.Equal(t, jPIN, openTestPinBlock(t, string(jgResp[4:]), pinblock.ISO3))

	// JG: wrong account with 'J' + 32H -> Err14.
	badAccReq := append(append([]byte(nil), zpkEncBlock...), []byte("01400000123457"+encPINJC+"%01")...)
	_, err = ExecuteJG(badAccReq)
	require.ErrorIs(t, err, errorcodes.Err14)

	// JG: missing 'J' tag under Key-Block LMK -> Err46.
	badTagReq := append(append([]byte(nil), zpkEncBlock...), []byte("01"+jAccount+"12345%01")...)
	_, err = ExecuteJG(badTagReq)
	require.ErrorIs(t, err, errorcodes.Err46)

	// JG: 'J' + 32H PIN passed with Variant ZPK -> Err46.
	_, err = ExecuteJG([]byte("U" + jPinKeyHex + "01" + jAccount + encPINJC))
	require.ErrorIs(t, err, errorcodes.Err46)

	// JG: decrypt-only ZPK ('D') rejected -> ErrA8.
	badModeReq := append(append([]byte(nil), zpkDecBlock...), []byte("01"+jAccount+encPINJC+"%01")...)
	_, err = ExecuteJG(badModeReq)
	require.ErrorIs(t, err, errorcodes.ErrA8)

	// JE: wrong trailing LMK %02 -> ErrA3.
	wrongLMKReq := append(append([]byte(nil), zpkDecBlock...), []byte(srcBlock+jFormatISO0+jAccount+"%02")...)
	_, err = ExecuteJE(wrongLMKReq)
	require.ErrorIs(t, err, errorcodes.ErrA3)
}
