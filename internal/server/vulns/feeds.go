// Package vulns finds the known vulnerabilities (CVEs) in the packages
// installed on Debian and Ubuntu hosts. It reads the distributions' own
// published lists, so a fix backported by the distribution counts, and
// compares them here: no host's data is sent anywhere.
package vulns

import (
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// maxFeed bounds a feed once it is decompressed.
const maxFeed = 2 << 30

// Open returns a feed's content, decompressing gzip and bzip2.
func Open(r io.Reader) (io.Reader, error) {
	b := bufio.NewReaderSize(r, 64<<10)
	magic, _ := b.Peek(3)
	switch {
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		z, err := gzip.NewReader(b)
		if err != nil {
			return nil, err
		}
		return io.LimitReader(z, maxFeed), nil
	case string(magic) == "BZh":
		return io.LimitReader(bzip2.NewReader(b), maxFeed), nil
	}
	return io.LimitReader(b, maxFeed), nil
}

// Info describes a CVE.
type Info struct {
	Severity string // Ubuntu's priority: critical, high, medium, low; "" = not rated
	CVSS     string // base score
	Summary  string
	// Exploited: in CISA's catalog of vulnerabilities known to be used in
	// attacks.
	Exploited     bool
	ExploitName   string
	ExploitedFrom string // date added, 2026-12-23
}

// Entry says that a source package is, or was, affected in one release.
type Entry struct {
	CVE     string
	Release string // bookworm, noble
	Source  string
	Fixed   string // the first version with the fix; "" = none yet
	Pro     bool   // the fix comes only with Ubuntu Pro
	Kernel  bool   // counts for the running kernel only
}

const maxSummary = 400

// Summary cuts a description to a few lines.
func Summary(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxSummary {
		s = strings.TrimSpace(string(r[:maxSummary])) + "…"
	}
	return s
}

var cveRE = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// ValidCVE reports whether s is a CVE ID.
func ValidCVE(s string) bool { return len(s) < 30 && cveRE.MatchString(s) }

// Debian reads the security tracker's JSON (package → CVE → releases) and
// calls f for each entry of the wanted releases. Entries Debian calls
// unimportant or can't judge are left out.
func Debian(r io.Reader, releases map[string]bool, f func(e Entry, description string)) error {
	d := json.NewDecoder(r)
	if err := delim(d, '{'); err != nil {
		return fmt.Errorf("Debian's list: %w", err)
	}
	n := 0
	for d.More() {
		pkg, err := key(d)
		if err != nil {
			return err
		}
		if err := delim(d, '{'); err != nil {
			return fmt.Errorf("Debian's list, %s: %w", pkg, err)
		}
		for d.More() {
			cve, err := key(d)
			if err != nil {
				return err
			}
			var v struct {
				Description string `json:"description"`
				Releases    map[string]struct {
					Status  string `json:"status"`
					Fixed   string `json:"fixed_version"`
					Urgency string `json:"urgency"`
				} `json:"releases"`
			}
			if err := d.Decode(&v); err != nil {
				return fmt.Errorf("Debian's list, %s %s: %w", pkg, cve, err)
			}
			n++
			if !ValidCVE(cve) {
				continue // TEMP-… entries have no CVE yet
			}
			for rel, x := range v.Releases {
				if !releases[rel] || x.Urgency == "unimportant" {
					continue
				}
				e := Entry{CVE: cve, Release: rel, Source: pkg, Kernel: pkg == "linux"}
				switch x.Status {
				case "resolved":
					if x.Fixed == "" || x.Fixed == "0" {
						continue // this release never had it
					}
					e.Fixed = x.Fixed
				case "open":
				default:
					continue
				}
				f(e, v.Description)
			}
		}
		if err := delim(d, '}'); err != nil {
			return err
		}
	}
	if err := delim(d, '}'); err != nil {
		return err
	}
	if n < 1 {
		return errors.New("Debian's list is empty")
	}
	return nil
}

func delim(d *json.Decoder, want json.Delim) error {
	t, err := d.Token()
	if err != nil {
		return err
	}
	if t != want {
		return fmt.Errorf("unexpected %v", t)
	}
	return nil
}

func key(d *json.Decoder) (string, error) {
	t, err := d.Token()
	if err != nil {
		return "", err
	}
	s, ok := t.(string)
	if !ok {
		return "", fmt.Errorf("unexpected %v", t)
	}
	return s, nil
}

type ovalCriteria struct {
	Criteria  []ovalCriteria `xml:"criteria"`
	Criterion []struct {
		Comment string `xml:"comment,attr"`
	} `xml:"criterion"`
}

func (c ovalCriteria) comments(f func(string)) {
	for _, x := range c.Criterion {
		f(x.Comment)
	}
	for _, x := range c.Criteria {
		x.comments(f)
	}
}

type ovalDefinition struct {
	Class       string `xml:"class,attr"`
	Description string `xml:"metadata>description"`
	CVE         struct {
		ID       string `xml:",chardata"`
		Priority string `xml:"priority,attr"`
		Score    string `xml:"cvss_score,attr"`
	} `xml:"metadata>advisory>cve"`
	Criteria ovalCriteria `xml:"criteria"`
}

// What Ubuntu writes for each affected package. The version is the first
// one with the fix; without one there is no fix yet.
var (
	ovalPackage = regexp.MustCompile(`^(\S+) (?:source )?package in (\S+?),? (?:is|was|might|has) .*?(?:\(note: '([^']+)'\))?\.?$`)
	ovalKernel  = regexp.MustCompile(`^'([^']+)' kernel in (\S+?),? .*?(?:\(note: '([^']+)'\))?\.?$`)
	ovalRunning = regexp.MustCompile(`^Is kernel '([^']+)' running\?$`)
)

// Ubuntu reads a release's OVAL file of CVEs. f gets each CVE with its
// entries (none when no package of the release is affected). Those Ubuntu
// calls negligible have no entries.
func Ubuntu(r io.Reader, release string, f func(cve string, i Info, es []Entry)) error {
	d := xml.NewDecoder(r)
	n, odd := 0, 0
	for {
		t, err := d.Token()
		if err == io.EOF {
			return errors.New("Ubuntu's list ends early")
		}
		if err != nil {
			return fmt.Errorf("Ubuntu's list: %w", err)
		}
		if e, ok := t.(xml.EndElement); ok && e.Name.Local == "definitions" {
			break // the rest repeats the comments in machine form
		}
		s, ok := t.(xml.StartElement)
		if !ok || s.Name.Local != "definition" {
			continue
		}
		var def ovalDefinition
		if err := d.DecodeElement(&def, &s); err != nil {
			return fmt.Errorf("Ubuntu's list: %w", err)
		}
		cve := strings.TrimSpace(def.CVE.ID)
		if def.Class != "vulnerability" || !ValidCVE(cve) {
			continue
		}
		n++
		i := Info{Severity: severity(def.CVE.Priority), CVSS: score(def.CVE.Score), Summary: Summary(def.Description)}
		var es []Entry
		running, fixed := map[string]bool{}, map[string]bool{}
		def.Criteria.comments(func(c string) {
			if m := ovalPackage.FindStringSubmatch(c); m != nil {
				es = append(es, Entry{CVE: cve, Release: release, Source: m[1], Fixed: m[3], Pro: strings.HasPrefix(m[2], "esm-")})
			} else if m := ovalKernel.FindStringSubmatch(c); m != nil {
				fixed[m[1]] = true
				es = append(es, Entry{CVE: cve, Release: release, Source: m[1], Fixed: m[3], Pro: strings.HasPrefix(m[2], "esm-"), Kernel: true})
			} else if m := ovalRunning.FindStringSubmatch(c); m != nil {
				running[m[1]] = true
			} else {
				odd++
			}
		})
		for k := range running {
			if !fixed[k] { // affected, and no version has the fix
				es = append(es, Entry{CVE: cve, Release: release, Source: k, Kernel: true})
			}
		}
		if def.CVE.Priority == "negligible" {
			es = nil
		}
		f(cve, i, es)
	}
	switch {
	case n == 0:
		return errors.New("Ubuntu's list has no CVEs: its format may have changed")
	case odd > n/10:
		return fmt.Errorf("Ubuntu's list has %d entries in a form this version doesn't know", odd)
	}
	return nil
}

func severity(p string) string {
	switch p = strings.ToLower(p); p {
	case "critical", "high", "medium", "low":
		return p
	case "negligible":
		return "low"
	}
	return ""
}

var scoreRE = regexp.MustCompile(`^\d{1,2}(\.\d)?$`)

func score(s string) string {
	if scoreRE.MatchString(s) {
		return s
	}
	return ""
}

// Exploited reads CISA's catalog of vulnerabilities known to be exploited.
func Exploited(r io.Reader) (map[string]Info, error) {
	var k struct {
		V []struct {
			ID    string `json:"cveID"`
			Name  string `json:"vulnerabilityName"`
			Added string `json:"dateAdded"`
			Short string `json:"shortDescription"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(r).Decode(&k); err != nil {
		return nil, fmt.Errorf("CISA's catalog: %w", err)
	}
	if len(k.V) == 0 {
		return nil, errors.New("CISA's catalog is empty")
	}
	out := make(map[string]Info, len(k.V))
	for _, v := range k.V {
		if ValidCVE(v.ID) {
			out[v.ID] = Info{Exploited: true, ExploitName: Summary(v.Name), ExploitedFrom: Summary(v.Added), Summary: Summary(v.Short)}
		}
	}
	return out, nil
}
