module aurora.local/nitro

go 1.27.0

require (
	aurora.local/winattest v0.0.0
	github.com/fxamacker/cbor/v2 v2.9.0
	github.com/veraison/go-cose v1.3.0
	golang.org/x/sys v0.45.0
)

require github.com/x448/float16 v0.8.4 // indirect

replace aurora.local/winattest => ../winattest
