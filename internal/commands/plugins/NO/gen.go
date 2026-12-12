//go:build tinygo.wasm

//go:generate plugingen -cmd=NO -logic=github.com/andrei-cloud/go_hsm/internal/hsm/logic -version=1.0.0 -desc "HSM Status" -author "Denis Stark" -out=.
package main
