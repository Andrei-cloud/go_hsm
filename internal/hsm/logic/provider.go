package logic

import (
	"sync/atomic"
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
	FirmwareVersion func() (string, error)
	// EncryptPINUnderLMK / DecryptPINUnderLMK move a PIN to and from encryption under
	// LMK pair 02-03, bound to the 12-digit account number. They answer an
	// errorcodes.HSMError on failure.
	EncryptPINUnderLMK func(pin, account string) (string, error)
	DecryptPINUnderLMK func(enc, account string) (string, error)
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

func GetLMKProvider() LMKProvider {
	p := lmkProviderPtr.Load()
	if p != nil {
		return *p
	}
	return LMKProvider{
		EncryptUnderLMK: encryptUnderLMK,
		DecryptUnderLMK: decryptUnderLMK,
		RandomKey:       randomKey,
		FirmwareVersion: firmwareVersion,

		EncryptPINUnderLMK: encryptPINUnderLMK,
		DecryptPINUnderLMK: decryptPINUnderLMK,
	}
}

func SetLMKProvider(p LMKProvider) {
	lmkProviderPtr.Store(&p)
}

func SetDefaultLMKProvider() {
	SetLMKProvider(LMKProvider{
		EncryptUnderLMK: encryptUnderLMK,
		DecryptUnderLMK: decryptUnderLMK,
		RandomKey:       randomKey,
		FirmwareVersion: firmwareVersion,

		EncryptPINUnderLMK: encryptPINUnderLMK,
		DecryptPINUnderLMK: decryptPINUnderLMK,
	})
}
