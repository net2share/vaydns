package buildinfo

import "testing"

func TestChoose(t *testing.T) {
	for _, test := range []struct{ linked, module, expected string }{
		{"0.3.0", "", "0.3.0"},
		{"0.3.0", "v0.3.1-0.20261229092305-cba50fe1a2b3+dirty", "0.3.0"},
		{"", "v0.3.0", "0.3.0"},
		{"", "v0.3.1-0.20261229092305-cba50fe1a2b3", "0.3.1-0.20261229092305-cba50fe1a2b3"},
		{"", "(devel)", "dev"},
		{"", "", "dev"},
		{"dev", "v0.3.0", "dev"},
	} {
		if got := choose(test.linked, test.module); got != test.expected {
			t.Errorf("%+v: %s", test, got)
		}
	}
}
