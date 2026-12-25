package main

import (
	"flag"
	"io"
	"slices"
	"testing"
)

// TestParse: options count wherever they stand, and nothing is left over. An
// option that isn't read means the installed server's database.
func TestParse(t *testing.T) {
	for _, x := range []struct {
		args, names, want []string // want nil: refused
		config            string
	}{
		{[]string{"dist", "-config", "x"}, []string{"DIR"}, []string{"dist"}, "x"},
		{[]string{"-config", "x", "dist"}, []string{"DIR"}, []string{"dist"}, "x"},
		{[]string{"--config=x", "dist"}, []string{"DIR"}, []string{"dist"}, "x"},
		{[]string{"dist"}, []string{"DIR"}, []string{"dist"}, "default"},
		{[]string{"-config", "x"}, nil, []string{}, "x"},
		{nil, nil, []string{}, "default"},
		{[]string{"dist", "more", "-config", "x"}, []string{"DIR"}, nil, ""},
		{[]string{"x", "-config", "x"}, nil, nil, ""},
		{[]string{"-config", "x"}, []string{"DIR"}, nil, ""},
		{[]string{"dist", "-wrong"}, []string{"DIR"}, nil, ""},
	} {
		fs := flag.NewFlagSet("release import", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		config := fs.String("config", "default", "")
		got, err := parse(fs, x.args, x.names...)
		if x.want == nil {
			if err == nil {
				t.Errorf("%q: accepted as %q", x.args, got)
			}
			continue
		}
		if err != nil || !slices.Equal(got, x.want) || *config != x.config {
			t.Errorf("%q: %q, config %q, %v", x.args, got, *config, err)
		}
	}
}
