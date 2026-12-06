package schemas

//go:generate go run github.com/atombender/go-jsonschema@v0.23.0 --only-models --struct-name-from-title --capitalization ID,CEL,VEX -p schemas -o schemas_gen.go vex-statement.schema.json
