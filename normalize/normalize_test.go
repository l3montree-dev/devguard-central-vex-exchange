package normalize

import (
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/stretchr/testify/assert"
)

func TestPathPattern(t *testing.T) {
	cases := []struct {
		name     string
		pattern  schemas.PathPattern
		expected schemas.PathPattern
	}{
		{"consecutive wildcards are collapsed", schemas.PathPattern{"A", "*", "*", "*", "B"}, schemas.PathPattern{"A", "*", "B"}},
		{"leading wildcard is removed", schemas.PathPattern{"*", "A"}, schemas.PathPattern{"A"}},
		{"leading wildcards are removed, trailing ones collapsed", schemas.PathPattern{"*", "*", "A", "*", "*"}, schemas.PathPattern{"A", "*"}},
		{"wildcards between elements are kept", schemas.PathPattern{"*", "A", "*", "B"}, schemas.PathPattern{"A", "*", "B"}},
		{"only wildcards", schemas.PathPattern{"*", "*"}, schemas.PathPattern{"*"}},
		{"without wildcards", schemas.PathPattern{"A", "B"}, schemas.PathPattern{"A", "B"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, PathPattern(tc.pattern))
		})
	}
}

func TestPathPattern_DoesNotModifyTheInput(t *testing.T) {
	pattern := schemas.PathPattern{"A", "*", "*", "B"}
	PathPattern(pattern)
	assert.Equal(t, schemas.PathPattern{"A", "*", "*", "B"}, pattern)
}
