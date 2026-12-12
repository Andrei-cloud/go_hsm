//go:build tinygo.wasm

//go:generate plugingen -cmd=JC -logic=github.com/andrei-cloud/go_hsm/internal/hsm/logic -version=1.0.0 -desc "Translate a PIN from TPK to LMK encryption" -author "Denis Stark" -out=.
package main
