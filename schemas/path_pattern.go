package schemas

import (
	"database/sql/driver"
	"fmt"
	"strings"

	"github.com/package-url/packageurl-go"
)

// a path pattern is stored as its elements separated by spaces, the schema does not allow whitespace in a path
// element. A CEL statement has no path pattern, stored as NULL.

func (pattern PathPattern) GormDataType() string {
	return "text"
}

func (pattern PathPattern) Value() (driver.Value, error) {
	if pattern == nil {
		return nil, nil
	}
	elements := make([]string, len(pattern))
	for i, element := range pattern {
		elements[i] = string(element)
	}
	return strings.Join(elements, " "), nil
}

func (pattern *PathPattern) Scan(src any) error {
	var value string
	switch src := src.(type) {
	case nil:
		*pattern = nil
		return nil
	case string:
		value = src
	case []byte:
		value = string(src)
	default:
		return fmt.Errorf("cannot scan %T into a path pattern", src)
	}

	elements := strings.Fields(value)
	*pattern = make(PathPattern, len(elements))
	for i, element := range elements {
		(*pattern)[i] = PathElement(element)
	}
	return nil
}

// instances look statements up by the purl without version, so the exchange and the instances have to split
// purls the same way
func (element PathElement) Split() (ecosystem string, purlWithoutVersion string, version string, ok bool) {
	purl, err := packageurl.FromString(string(element))
	if err != nil || purl.Type == "" || purl.Name == "" {
		return "", "", "", false
	}
	// built from the decoded parts, the encoding of the namespace must not change the key
	name := purl.Name
	if purl.Namespace != "" {
		name = purl.Namespace + "/" + name
	}
	return purl.Type, "pkg:" + purl.Type + "/" + name, purl.Version, true
}

// PurlIndex is the last purl of a path pattern, split so statements can be looked up by purl or ecosystem. The
// exchange and the instances embed it in their tables, so both split the same way.
type PurlIndex struct {
	Ecosystem          string `gorm:"type:text;index"`
	PurlWithoutVersion string `gorm:"type:text;index"`
	Version            string `gorm:"type:text"`
}

func (pattern PathPattern) StatedPackage() string {
	for _, element := range pattern {
		if strings.HasPrefix(string(element), "pkg:") {
			return string(element)
		}
	}
	return ""
}

func NewPurlIndex(pattern PathPattern) (PurlIndex, bool) {
	for i := len(pattern) - 1; i >= 0; i-- {
		if ecosystem, purlWithoutVersion, version, ok := pattern[i].Split(); ok {
			return PurlIndex{Ecosystem: ecosystem, PurlWithoutVersion: purlWithoutVersion, Version: version}, true
		}
	}
	return PurlIndex{}, false
}
