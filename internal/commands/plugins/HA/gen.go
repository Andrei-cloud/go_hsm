//go:build tinygo.wasm

//go:generate plugingen -cmd=HA -logic=github.com/andrei-cloud/go_hsm/internal/hsm/logic -version=1.0.0 -desc "Generate a TAK under a TMK and the LMK" -author "Denis Stark" -out=.
package main
