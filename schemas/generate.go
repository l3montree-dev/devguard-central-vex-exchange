// Package schemas holds the JSON schemas of the exchange format and the Go types generated from them.
package schemas

//go:generate go run github.com/atombender/go-jsonschema@v0.23.0 --only-models --struct-name-from-title --capitalization ID,CEL,VEX -p schemas -o schemas_gen.go path-pattern-vex-statement.schema.json cel-vex-statement.schema.json vex-recommendation.schema.json
