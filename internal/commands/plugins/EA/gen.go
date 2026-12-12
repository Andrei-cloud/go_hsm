//go:build tinygo.wasm

//go:generate plugingen -cmd=EA -logic=github.com/andrei-cloud/go_hsm/internal/hsm/logic -version=1.0.0 -desc "Verify an interchange PIN using the IBM 3624 offset method" -author "Denis Stark" -out=.
package main
