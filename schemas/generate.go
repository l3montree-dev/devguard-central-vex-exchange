package schemas

//go:generate go run github.com/atombender/go-jsonschema@v0.23.0 --only-models --struct-name-from-title --capitalization ID,CEL,VEX -p schemas -o schemas_gen.go path-pattern-vex-statement.schema.json cel-vex-statement.schema.json vex-recommendation.schema.json
