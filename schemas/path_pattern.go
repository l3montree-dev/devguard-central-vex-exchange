package schemas

import (
	"database/sql/driver"
	"fmt"
	"strings"
)

// a path pattern is stored as its elements separated by spaces, the schema does not allow whitespace in a path
// element

func (pattern PathPattern) GormDataType() string {
	return "text"
}

func (pattern PathPattern) Value() (driver.Value, error) {
	elements := make([]string, len(pattern))
	for i, element := range pattern {
		elements[i] = string(element)
	}
	return strings.Join(elements, " "), nil
}

func (pattern *PathPattern) Scan(src any) error {
	var value string
	switch src := src.(type) {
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
