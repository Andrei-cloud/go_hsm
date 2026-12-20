package plugins

import (
	"context"
	"crypto/des" //nolint:gosec // 3DES is required by Thales payShield PIN block encryption in E2E tests.
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/hsm"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/pinblock"
)

func expectedPluginCommands(t *testing.T, scaffoldsDir string) []string {
	t.Helper()

	entries, err := os.ReadDir(scaffoldsDir)
	if err != nil {
		t.Fatalf("read plugin scaffold dir %s: %v", scaffoldsDir, err)
	}

	commands := make([]string, 0, len(entries))

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		commands = append(commands, entry.Name())
	}

	if len(commands) == 0 {
		t.Fatalf("no plugin scaffold directories found in %s", scaffoldsDir)
	}

	return commands
}

func assertPluginsMetadataLoaded(t *testing.T, manager *PluginManager, commands []string) {
	t.Helper()

	for _, cmd := range commands {
		version, desc, author := manager.GetPluginMetadata(cmd)
		if version == "N/A" || desc == "N/A" || author == "N/A" {
			t.Errorf(
				"plugin %s failed to load or returned incomplete metadata (version=%q, desc=%q, author=%q)",
				cmd,
				version,
				desc,
				author,
			)
		}
	}
}

func assertSmokeCommand(
	t *testing.T,
	manager *PluginManager,
	cmd string,
	payload []byte,
	wantPrefix string,
	wantSuffix string,
) {
	t.Helper()

	resp, err := manager.ExecuteCommand(cmd, payload)
	if err != nil {
		t.Fatalf("execute %s plugin: %v", cmd, err)
	}

	got := string(resp)
	if !strings.HasPrefix(got, wantPrefix) || !strings.HasSuffix(got, wantSuffix) {
		t.Fatalf(
			"%s response = %q, want prefix %q and suffix %q",
			cmd,
			got,
			wantPrefix,
			wantSuffix,
		)
	}
}

// TestPluginManager_LoadBuiltPlugins verifies that every TinyGo WASM command plugin
// compiles, initializes under wazero with real host functions, exports valid metadata,
// and executes live NC and B2 smoke requests.
//
// Set GO_HSM_REQUIRE_PLUGINS=1 (used in CI after `make plugins`) to fail if built
// `.wasm` artifacts are absent; otherwise the test skips when `plugins/` has not been built.
func TestPluginManager_LoadBuiltPlugins(t *testing.T) {
	pluginsDir := filepath.Join("..", "..", "plugins")
	scaffoldsDir := filepath.Join("..", "commands", "plugins")
	requirePlugins := os.Getenv("GO_HSM_REQUIRE_PLUGINS") == "1"

	matches, err := filepath.Glob(filepath.Join(pluginsDir, "*.wasm"))
	if err != nil {
		t.Fatalf("glob built plugins: %v", err)
	}

	if len(matches) == 0 {
		if requirePlugins {
			t.Fatalf("GO_HSM_REQUIRE_PLUGINS=1 but no .wasm files found in %s", pluginsDir)
		}

		t.Skip("skipping WASM plugin smoke test: no built plugins in ../../plugins")
	}

	commands := expectedPluginCommands(t, scaffoldsDir)

	hsmInstance, err := hsm.NewHSM(hsm.FirmwareVersion, false)
	if err != nil {
		t.Fatalf("create HSM instance: %v", err)
	}

	ctx := context.Background()

	manager := NewPluginManager(ctx, hsmInstance, WithPoolSize(2))
	defer func() {
		if closeErr := manager.Close(); closeErr != nil {
			t.Errorf("close plugin manager: %v", closeErr)
		}
	}()

	if err := manager.LoadAll(pluginsDir); err != nil {
		t.Fatalf("load plugins from %s: %v", pluginsDir, err)
	}

	assertPluginsMetadataLoaded(t, manager, commands)
	assertSmokeCommand(t, manager, "NC", nil, "ND00", hsm.FirmwareVersion)
	assertSmokeCommand(t, manager, "B2", []byte("0005HELLO"), "B300", "HELLO")
	assertKeyBlockE2ESmoke(t, manager, hsmInstance)
}

func assertKeyBlockE2ESmoke(t *testing.T, manager *PluginManager, hsmInst *hsm.HSM) {
	t.Helper()

	zmkBlock, _ := mustGenerateKeyBlock(t, manager, "0FFFS%01#K0T2B00E00")
	zpk1Block, zpk1KCV := mustGenerateKeyBlock(t, manager, "0FFFS%01#72T2B00E00")
	zpk2Block, _ := mustGenerateKeyBlock(t, manager, "0FFFS%01#72T2B00E00")
	macBlock, macKCV := mustGenerateKeyBlock(t, manager, "0FFFS%01#M3T2C00E00")
	aesBlock, aesKCV := mustGenerateKeyBlock(t, manager, "0FFFS%01#D0A3B00N00")

	// BU verifies 6H KCV for both TDES and AES-256 key blocks.
	assertSmokeCommand(t, manager, "BU", []byte("FF1"+zpk1Block+";01%01"), "BV00", zpk1KCV)
	assertSmokeCommand(t, manager, "BU", []byte("FF5"+aesBlock+";01%01"), "BV00", aesKCV)

	// HA strictly rejects key-block TMK with A1.
	assertSmokeCommand(t, manager, "HA", []byte(zmkBlock), "HBA1", "")

	// JE -> JG -> CC round-trip using Key-Block ZPKs and AES Key-Block PIN under LMK ('J' + 32H).
	assertKeyBlockPINE2E(t, manager, hsmInst, zpk1Block, zpk2Block)

	// M6 -> M8 -> A8 ('R' TR-31) -> A6 ('R' -> 'S') -> M8 round-trip.
	assertKeyBlockMACAndExchangeE2E(t, manager, zmkBlock, macBlock, macKCV)
}

func mustGenerateKeyBlock(t *testing.T, manager *PluginManager, payload string) (string, string) {
	t.Helper()

	resp, err := manager.ExecuteCommand("A0", []byte(payload))
	if err != nil {
		t.Fatalf("execute A0(%s): %v", payload, err)
	}

	got := string(resp)
	if !strings.HasPrefix(got, "A100S") {
		t.Fatalf("A0(%s) response = %q, want prefix A100S", payload, got)
	}

	bodyLen, err := strconv.Atoi(got[6:10])
	if err != nil {
		t.Fatalf("parse A0 key block length from %q: %v", got, err)
	}

	kbEnd := 4 + 1 + bodyLen
	if len(got) != kbEnd+6 {
		t.Fatalf("A0(%s) response len = %d, want %d", payload, len(got), kbEnd+6)
	}

	return got[4:kbEnd], got[kbEnd:]
}

func assertKeyBlockPINE2E(
	t *testing.T,
	manager *PluginManager,
	hsmInst *hsm.HSM,
	zpk1Block, zpk2Block string,
) {
	t.Helper()

	const (
		clearPIN  = "1234"
		account12 = "400000123456"
	)

	unwrappedZPK1, err := hsmInst.UnwrapKeyBlock([]byte(zpk1Block), hsm.DefaultKeyBlockLMKID)
	if err != nil {
		t.Fatalf("unwrap generated ZPK1: %v", err)
	}

	pinBlockHex := mustEncryptTestISO0PINBlock(t, unwrappedZPK1.ClearKey, clearPIN, account12)

	// JE: ZPK1 -> AES Key-Block LMK ('J' + 32H).
	jeResp, err := manager.ExecuteCommand("JE", []byte(zpk1Block+pinBlockHex+"01"+account12+"%01"))
	if err != nil {
		t.Fatalf("execute JE: %v", err)
	}

	jeStr := string(jeResp)
	if !strings.HasPrefix(jeStr, "JF00J") || len(jeStr) != 4+1+32 {
		t.Fatalf("JE response = %q, want JF00J + 32H", jeStr)
	}

	lmkPIN := jeStr[4:]

	// JG: AES Key-Block LMK ('J' + 32H) -> ZPK2.
	jgResp, err := manager.ExecuteCommand("JG", []byte(zpk2Block+"01"+account12+lmkPIN+"%01"))
	if err != nil {
		t.Fatalf("execute JG: %v", err)
	}

	jgStr := string(jgResp)
	if !strings.HasPrefix(jgStr, "JH00") || len(jgStr) != 4+16 {
		t.Fatalf("JG response = %q, want JH00 + 16H", jgStr)
	}

	// CC: ZPK2 -> ZPK1 must recover the exact original PIN block under ZPK1.
	ccReq := zpk2Block + zpk1Block + "12" + jgStr[4:] + "0101" + account12 + "%01"
	assertSmokeCommand(t, manager, "CC", []byte(ccReq), "CD0004", pinBlockHex+"01")
}

func mustEncryptTestISO0PINBlock(t *testing.T, clearZPK []byte, clearPIN, account12 string) string {
	t.Helper()

	clearBlockHex, err := pinblock.EncodePinBlock(clearPIN, account12, pinblock.ISO0)
	if err != nil {
		t.Fatalf("encode ISO0 PIN block: %v", err)
	}

	clearBlock, err := hex.DecodeString(clearBlockHex)
	if err != nil {
		t.Fatalf("decode ISO0 PIN block hex: %v", err)
	}

	//nolint:gosec // 3DES is required by Thales payShield ISO-0 PIN block encryption.
	cipher1, err := des.NewTripleDESCipher(cryptoutils.PrepareTripleDESKey(clearZPK))
	if err != nil {
		t.Fatalf("create ZPK1 cipher: %v", err)
	}

	encUnderZPK1 := make([]byte, len(clearBlock))
	cipher1.Encrypt(encUnderZPK1, clearBlock)

	return strings.ToUpper(hex.EncodeToString(encUnderZPK1))
}

func assertKeyBlockMACAndExchangeE2E(
	t *testing.T,
	manager *PluginManager,
	zmkBlock, macBlock, macKCV string,
) {
	t.Helper()

	msg := "0018Now is the time for all "

	// M6: generate 16H retail MAC under Key-Block MAC key.
	m6Resp, err := manager.ExecuteCommand("M6", []byte("00131FFF"+macBlock+msg+"%01"))
	if err != nil {
		t.Fatalf("execute M6: %v", err)
	}

	m6Str := string(m6Resp)
	if !strings.HasPrefix(m6Str, "M700") || len(m6Str) != 4+16 {
		t.Fatalf("M6 response = %q, want M700 + 16H", m6Str)
	}

	macHex := m6Str[4:]
	assertSmokeCommand(t, manager, "M8", []byte("00131FFF"+macBlock+msg+macHex+"%01"), "M900", "")

	// A8: export MAC key block under ZMK as TR-31 ('R').
	a8Resp, err := manager.ExecuteCommand("A8", []byte("FFF"+zmkBlock+macBlock+"R%01"))
	if err != nil {
		t.Fatalf("execute A8: %v", err)
	}

	a8Str := string(a8Resp)
	if !strings.HasPrefix(a8Str, "A900R") || !strings.HasSuffix(a8Str, macKCV) {
		t.Fatalf("A8 response = %q, want prefix A900R and suffix %q", a8Str, macKCV)
	}

	tr31Block := a8Str[4 : len(a8Str)-6]

	// A6: re-import TR-31 block under Key-Block ZMK into Key-Block LMK ('S').
	a6Resp, err := manager.ExecuteCommand("A6", []byte("FFF"+zmkBlock+tr31Block+"S%01"))
	if err != nil {
		t.Fatalf("execute A6: %v", err)
	}

	a6Str := string(a6Resp)
	if !strings.HasPrefix(a6Str, "A700S") || !strings.HasSuffix(a6Str, macKCV) {
		t.Fatalf("A6 response = %q, want prefix A700S and suffix %q", a6Str, macKCV)
	}

	reimportedMACBlock := a6Str[4 : len(a6Str)-6]

	// M8: verify original MAC against the re-imported Key-Block MAC key.
	assertSmokeCommand(t, manager, "M8", []byte("00131FFF"+reimportedMACBlock+msg+macHex+"%01"), "M900", "")
}

// TestPluginManager_CloseConcurrentExecute ensures Close never races with concurrent
// ExecuteCommand calls on the inFlight WaitGroup.
func TestPluginManager_CloseConcurrentExecute(t *testing.T) {
	hsmInstance, err := hsm.NewHSM(hsm.FirmwareVersion, false)
	if err != nil {
		t.Fatalf("create HSM instance: %v", err)
	}

	const iterations = 50

	for range iterations {
		manager := NewPluginManager(context.Background(), hsmInstance)

		var workers sync.WaitGroup
		for range 8 {
			workers.Go(func() {
				_, _ = manager.ExecuteCommand("NC", nil)
			})
		}

		if closeErr := manager.Close(); closeErr != nil {
			t.Fatalf("close plugin manager: %v", closeErr)
		}

		workers.Wait()
	}
}
