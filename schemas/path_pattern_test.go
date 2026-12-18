package schemas

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPathElementSplit(t *testing.T) {
	cases := []struct {
		element            PathElement
		ecosystem          string
		purlWithoutVersion string
		version            string
	}{
		{"pkg:npm/lib@1.2.3", "npm", "pkg:npm/lib", "1.2.3"},
		{"pkg:npm/lib@>=1.0.0,<2.0.0", "npm", "pkg:npm/lib", ">=1.0.0,<2.0.0"},
		{"pkg:npm/@scope/lib@*", "npm", "pkg:npm/@scope/lib", "*"},
		{"pkg:npm/@scope/lib", "npm", "pkg:npm/@scope/lib", ""},
		{"pkg:golang/golang.org/x/crypto@v0.17.0", "golang", "pkg:golang/golang.org/x/crypto", "v0.17.0"},
		{"pkg:oci/rancher-agent@*?repository_url=index.docker.io/rancher/rancher-agent", "oci", "pkg:oci/rancher-agent", "*"},
		{"pkg:deb/debian/krb5@1.20-1#subpath", "deb", "pkg:deb/debian/krb5", "1.20-1"},
	}
	for _, tc := range cases {
		t.Run(string(tc.element), func(t *testing.T) {
			ecosystem, purlWithoutVersion, version, ok := tc.element.Split()
			assert.True(t, ok)
			assert.Equal(t, tc.ecosystem, ecosystem)
			assert.Equal(t, tc.purlWithoutVersion, purlWithoutVersion)
			assert.Equal(t, tc.version, version)
		})
	}

	for _, element := range []PathElement{"*", "not a purl", "pkg:"} {
		_, _, _, ok := element.Split()
		assert.False(t, ok, element)
	}
}

func TestPathPatternStatedPackage(t *testing.T) {
	assert.Equal(t, "pkg:oci/image@*", PathPattern{"pkg:oci/image@*", "pkg:npm/lib@1.0.0"}.StatedPackage())
	assert.Equal(t, "pkg:npm/lib@1.0.0", PathPattern{"*", "pkg:npm/lib@1.0.0"}.StatedPackage())
	assert.Equal(t, "", PathPattern{"*"}.StatedPackage())
}
