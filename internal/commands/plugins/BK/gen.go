//go:build tinygo.wasm

//go:generate plugingen -cmd=BK -logic=github.com/andrei-cloud/go_hsm/internal/hsm/logic -version=1.0.0 -desc "Generate an IBM 3624 PIN offset" -author "Denis Stark" -out=.
package main
