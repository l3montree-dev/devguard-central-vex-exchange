package schemas

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaBaseURL = "https://api.exploitability-exchange.org/schemas/"

//go:embed *.schema.json
var schemaFiles embed.FS

// the generated types only carry the structure, conditions like the justification of a not affected
// statement are only checked by validating against the schemas themselves
var compiledSchemas = sync.OnceValues(func() (map[string]*jsonschema.Schema, error) {
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()

	names, err := fs.Glob(schemaFiles, "*.schema.json")
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		file, err := schemaFiles.Open(name)
		if err != nil {
			return nil, err
		}
		document, err := jsonschema.UnmarshalJSON(file)
		file.Close()
		if err != nil {
			return nil, fmt.Errorf("could not parse schema %s: %w", name, err)
		}
		if err := compiler.AddResource(schemaBaseURL+name, document); err != nil {
			return nil, err
		}
	}

	compiled := make(map[string]*jsonschema.Schema, len(names))
	for _, name := range names {
		schema, err := compiler.Compile(schemaBaseURL + name)
		if err != nil {
			return nil, fmt.Errorf("could not compile schema %s: %w", name, err)
		}
		compiled[name] = schema
	}
	return compiled, nil
})

func ValidatePathPatternVEXStatement(statement PathPatternVEXStatement) error {
	return validate("path-pattern-vex-statement.schema.json", statement)
}

func ValidateCELVEXStatement(statement CELVEXStatement) error {
	return validate("cel-vex-statement.schema.json", statement)
}

func ValidateVEXRecommendation(recommendation VEXRecommendation) error {
	return validate("vex-recommendation.schema.json", recommendation)
}

func validate(schemaName string, value any) error {
	compiled, err := compiledSchemas()
	if err != nil {
		return err
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	return compiled[schemaName].Validate(instance)
}
