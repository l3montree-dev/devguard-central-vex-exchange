package normalize

import (
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/stretchr/testify/assert"
)

func TestPathPattern(t *testing.T) {
	cases := []struct {
		name     string
		pattern  []schemas.PathElement
		expected []schemas.PathElement
	}{
		{"consecutive wildcards are collapsed", []schemas.PathElement{"A", "*", "*", "*", "B"}, []schemas.PathElement{"A", "*", "B"}},
		{"leading and trailing wildcards are collapsed", []schemas.PathElement{"*", "*", "A", "*", "*"}, []schemas.PathElement{"*", "A", "*"}},
		{"separated wildcards are kept", []schemas.PathElement{"*", "A", "*", "B"}, []schemas.PathElement{"*", "A", "*", "B"}},
		{"only wildcards", []schemas.PathElement{"*", "*"}, []schemas.PathElement{"*"}},
		{"without wildcards", []schemas.PathElement{"A", "B"}, []schemas.PathElement{"A", "B"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, PathPattern(tc.pattern))
		})
	}
}

func TestPathPattern_DoesNotModifyTheInput(t *testing.T) {
	pattern := []schemas.PathElement{"A", "*", "*", "B"}
	PathPattern(pattern)
	assert.Equal(t, []schemas.PathElement{"A", "*", "*", "B"}, pattern)
}
