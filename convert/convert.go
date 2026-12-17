// Package convert turns OpenVEX, CSAF and CycloneDX documents into path pattern statements: a statement about a
// component of a product becomes [product, *, component], one about the product itself [product, *].
package convert

import (
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	gocsaf "github.com/gocsaf/csaf/v3/csaf"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/openvex/go-vex/pkg/vex"
	"github.com/package-url/packageurl-go"
)

var ErrUnknownFormat = errors.New("unknown document format")

// Returns the statements and the products the document is made for.
func Document(document []byte) ([]schemas.VEXStatement, []string, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(document, &probe); err != nil {
		return nil, nil, err
	}
	switch {
	case probe["statements"] != nil:
		var doc vex.VEX
		if err := json.Unmarshal(document, &doc); err != nil {
			return nil, nil, err
		}
		statements := OpenVEX(&doc)
		return statements, statedProducts(statements), nil
	case probe["document"] != nil && probe["product_tree"] != nil:
		var advisory gocsaf.Advisory
		if err := json.Unmarshal(document, &advisory); err != nil {
			return nil, nil, err
		}
		statements := CSAF(&advisory)
		return statements, statedProducts(statements), nil
	case probe["bomFormat"] != nil:
		var bom cdx.BOM
		if err := json.Unmarshal(document, &bom); err != nil {
			return nil, nil, err
		}
		return CycloneDX(&bom), cycloneDXProducts(&bom), nil
	default:
		return nil, nil, ErrUnknownFormat
	}
}

// the converters put the product first in every path pattern
func statedProducts(statements []schemas.VEXStatement) []string {
	products := make([]string, 0, len(statements))
	for _, statement := range statements {
		products = append(products, string(statement.PathPattern[0]))
	}
	slices.Sort(products)
	return slices.Compact(products)
}

// a purl without version is a statement about every version
func pathElement(purl string) schemas.PathElement {
	parsed, err := packageurl.FromString(purl)
	if err != nil {
		// the exchange drops statements with invalid purls
		return schemas.PathElement(purl)
	}
	switch version := versionConstraint(parsed.Version); {
	case version == "":
		parsed.Version = "*"
	case version == parsed.Version:
		return schemas.PathElement(purl)
	default:
		parsed.Version = version
	}
	// ToString percent-encodes, path elements are compared in their decoded form
	decoded, err := url.PathUnescape(parsed.ToString())
	if err != nil {
		return schemas.PathElement(parsed.ToString())
	}
	return schemas.PathElement(decoded)
}

// sources write constraints like "v>= 10.9.0" (Node.js Security WG). Path elements must not contain whitespace,
// and semver libraries only accept the v prefix on a version, not on an operator.
func versionConstraint(version string) string {
	version = strings.Join(strings.Fields(version), "")
	if len(version) > 1 && (version[0] == 'v' || version[0] == 'V') && strings.ContainsRune("<>=!~^", rune(version[1])) {
		return version[1:]
	}
	return version
}

func pathPattern(product string, component string) schemas.PathPattern {
	if component == "" {
		return schemas.PathPattern{pathElement(product), "*"}
	}
	return schemas.PathPattern{pathElement(product), "*", pathElement(component)}
}

var justifications = []schemas.Justification{
	schemas.JustificationComponentNotPresent,
	schemas.JustificationVulnerableCodeNotPresent,
	schemas.JustificationVulnerableCodeNotInExecutePath,
	schemas.JustificationVulnerableCodeCannotBeControlledByAdversary,
	schemas.JustificationInlineMitigationsAlreadyExist,
}

// a justification is only allowed for a not affected statement
func justification(status schemas.Status, label string) *schemas.Justification {
	if status != schemas.StatusNotAffected || !slices.Contains(justifications, schemas.Justification(label)) {
		return nil
	}
	return new(schemas.Justification(label))
}

func nonEmpty(text string) *string {
	if text == "" {
		return nil
	}
	return &text
}

func vulnerabilityName(name string) string {
	name = strings.TrimSpace(name)
	if strings.HasPrefix(name, "http") {
		return path.Base(name)
	}
	return name
}

func firstTime(times ...*time.Time) *time.Time {
	for _, t := range times {
		if t != nil && !t.IsZero() {
			return t
		}
	}
	return nil
}

func parseTime(value string) *time.Time {
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return nil
	}
	return &t
}
