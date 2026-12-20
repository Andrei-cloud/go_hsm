package logic

import (
	"sync/atomic"
)

const (
	// lmkKindVariant identifies a registered Variant LMK returned by LMKTypeForID.
	lmkKindVariant byte = 'V'
	// lmkKindKeyBlock identifies a registered Key-Block LMK returned by LMKTypeForID.
	lmkKindKeyBlock byte = 'K'
)

var (
	lmkProviderPtr atomic.Pointer[LMKProvider]
	// LMKProviderInstance provides thread-safe access to the active LMKProvider.
	LMKProviderInstance = lmkProviderProxy{}
)

func init() {
	SetDefaultLMKProvider()
}

type LMKProvider struct {
	EncryptUnderLMK func(plainKey []byte, keyType string, schemeTag byte) ([]byte, error)
	DecryptUnderLMK func(encryptedKey []byte, keyType string, schemeTag byte) ([]byte, error)
	RandomKey       func(length int) ([]byte, error)
	RandomBytes     func(length int) ([]byte, error)
	FirmwareVersion func() (string, error)
	// EncryptPINUnderLMK / DecryptPINUnderLMK move a PIN to and from encryption under
	// LMK pair 02-03, bound to the 12-digit account number. They answer an
	// errorcodes.HSMError on failure.
	EncryptPINUnderLMK func(pin, account string) (string, error)
	DecryptPINUnderLMK func(enc, account string) (string, error)
	// Key-Block LMK host operations (Thales 'S' format & 'J' + 32H AES PIN under LMK).
	WrapLMKKeyBlock            func(headerTemplate, clearKey []byte, lmkID string) ([]byte, error)
	UnwrapLMKKeyBlock          func(keyBlock []byte, lmkID string) ([]byte, []byte, error)
	EncryptPINUnderKeyBlockLMK func(pin, account, lmkID string) (string, error)
	DecryptPINUnderKeyBlockLMK func(enc, account, lmkID string) (string, error)
	LMKTypeForID               func(lmkID string) (byte, error)
}

type lmkProviderProxy struct{}

func (lmkProviderProxy) EncryptUnderLMK(plainKey []byte, keyType string, schemeTag byte) ([]byte, error) {
	p := GetLMKProvider()
	if p.EncryptUnderLMK != nil {
		return p.EncryptUnderLMK(plainKey, keyType, schemeTag)
	}

	return encryptUnderLMK(plainKey, keyType, schemeTag)
}

func (lmkProviderProxy) DecryptUnderLMK(encryptedKey []byte, keyType string, schemeTag byte) ([]byte, error) {
	p := GetLMKProvider()
	if p.DecryptUnderLMK != nil {
		return p.DecryptUnderLMK(encryptedKey, keyType, schemeTag)
	}

	return decryptUnderLMK(encryptedKey, keyType, schemeTag)
}

func (lmkProviderProxy) RandomKey(length int) ([]byte, error) {
	p := GetLMKProvider()
	if p.RandomKey != nil {
		return p.RandomKey(length)
	}

	return randomKey(length)
}

func (lmkProviderProxy) RandomBytes(length int) ([]byte, error) {
	p := GetLMKProvider()
	if p.RandomBytes != nil {
		return p.RandomBytes(length)
	}

	return randomBytes(length)
}

func (lmkProviderProxy) FirmwareVersion() (string, error) {
	p := GetLMKProvider()
	if p.FirmwareVersion != nil {
		return p.FirmwareVersion()
	}

	return firmwareVersion()
}

func (lmkProviderProxy) EncryptPINUnderLMK(pin, account string) (string, error) {
	p := GetLMKProvider()
	if p.EncryptPINUnderLMK != nil {
		return p.EncryptPINUnderLMK(pin, account)
	}

	return encryptPINUnderLMK(pin, account)
}

func (lmkProviderProxy) DecryptPINUnderLMK(enc, account string) (string, error) {
	p := GetLMKProvider()
	if p.DecryptPINUnderLMK != nil {
		return p.DecryptPINUnderLMK(enc, account)
	}

	return decryptPINUnderLMK(enc, account)
}

func (lmkProviderProxy) WrapLMKKeyBlock(headerTemplate, clearKey []byte, lmkID string) ([]byte, error) {
	p := GetLMKProvider()
	if p.WrapLMKKeyBlock != nil {
		return p.WrapLMKKeyBlock(headerTemplate, clearKey, lmkID)
	}

	return wrapLMKKeyBlock(headerTemplate, clearKey, lmkID)
}

func (lmkProviderProxy) UnwrapLMKKeyBlock(keyBlock []byte, lmkID string) ([]byte, []byte, error) {
	p := GetLMKProvider()
	if p.UnwrapLMKKeyBlock != nil {
		return p.UnwrapLMKKeyBlock(keyBlock, lmkID)
	}

	return unwrapLMKKeyBlock(keyBlock, lmkID)
}

func (lmkProviderProxy) EncryptPINUnderKeyBlockLMK(pin, account, lmkID string) (string, error) {
	p := GetLMKProvider()
	if p.EncryptPINUnderKeyBlockLMK != nil {
		return p.EncryptPINUnderKeyBlockLMK(pin, account, lmkID)
	}

	return encryptPINUnderKeyBlockLMK(pin, account, lmkID)
}

func (lmkProviderProxy) DecryptPINUnderKeyBlockLMK(enc, account, lmkID string) (string, error) {
	p := GetLMKProvider()
	if p.DecryptPINUnderKeyBlockLMK != nil {
		return p.DecryptPINUnderKeyBlockLMK(enc, account, lmkID)
	}

	return decryptPINUnderKeyBlockLMK(enc, account, lmkID)
}

func (lmkProviderProxy) LMKTypeForID(lmkID string) (byte, error) {
	p := GetLMKProvider()
	if p.LMKTypeForID != nil {
		return p.LMKTypeForID(lmkID)
	}

	return lmkTypeForID(lmkID)
}

func GetLMKProvider() LMKProvider {
	p := lmkProviderPtr.Load()
	if p != nil {
		return *p
	}

	return defaultLMKProvider()
}

func SetLMKProvider(p LMKProvider) {
	lmkProviderPtr.Store(&p)
}

func SetDefaultLMKProvider() {
	SetLMKProvider(defaultLMKProvider())
}

func defaultLMKProvider() LMKProvider {
	return LMKProvider{
		EncryptUnderLMK:            encryptUnderLMK,
		DecryptUnderLMK:            decryptUnderLMK,
		RandomKey:                  randomKey,
		RandomBytes:                randomBytes,
		FirmwareVersion:            firmwareVersion,
		EncryptPINUnderLMK:         encryptPINUnderLMK,
		DecryptPINUnderLMK:         decryptPINUnderLMK,
		WrapLMKKeyBlock:            wrapLMKKeyBlock,
		UnwrapLMKKeyBlock:          unwrapLMKKeyBlock,
		EncryptPINUnderKeyBlockLMK: encryptPINUnderKeyBlockLMK,
		DecryptPINUnderKeyBlockLMK: decryptPINUnderKeyBlockLMK,
		LMKTypeForID:               lmkTypeForID,
	}
}
