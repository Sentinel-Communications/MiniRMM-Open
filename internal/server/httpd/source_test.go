package httpd

import "testing"

func TestSourceLink(t *testing.T) {
	v, u := Version, SourceURL
	t.Cleanup(func() { Version, SourceURL = v, u })
	for _, c := range []struct{ url, version, want string }{
		{"https://github.com/Sentinel-Communications/MiniRMM-Open", "0.17.0", "https://github.com/Sentinel-Communications/MiniRMM-Open/tree/v0.17.0"},
		{"https://github.com/Sentinel-Communications/MiniRMM-Open/", "0.17.0-alpha.1", "https://github.com/Sentinel-Communications/MiniRMM-Open/tree/v0.17.0-alpha.1"},
		{"https://github.com/Sentinel-Communications/MiniRMM-Open", "dev", "https://github.com/Sentinel-Communications/MiniRMM-Open"},
		{"https://git.example.org/fork", "1.0.0", "https://git.example.org/fork"},
		{"javascript:alert(1)", "1.0.0", ""},
		{"", "1.0.0", ""},
	} {
		SourceURL, Version = c.url, c.version
		if got := sourceLink(); got != c.want {
			t.Errorf("%q %q: %q, want %q", c.url, c.version, got, c.want)
		}
	}
}
