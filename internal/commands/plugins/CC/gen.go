//go:build tinygo.wasm

//go:generate plugingen -cmd=CC -logic=github.com/andrei-cloud/go_hsm/internal/hsm/logic -version=1.0.0 -desc "Translate a PIN from one ZPK to another" -author "Denis Stark" -out=.
package main
