package installtest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The aliases Windows PowerShell 5.1 starts with.
var psAliases = strings.Fields(`% ? ac asnp cat cd cfs chdir clc clear clhy cli
	clp cls clv cnsn compare copy cp cpi cpp curl cvpa dbp del diff dir dnsn ebp
	echo epal epcsv epsn erase etsn exsn fc fhx fl foreach ft fw gal gbp gc gcb
	gci gcm gcs gdr ghy gi gin gjb gl gm gmo gp gps gpv group gsn gsnp gsv gtz gu
	gv gwmi h history icm iex ihy ii ipal ipcsv ipmo ipsn irm ise iwmi iwr kill
	lp ls man md measure mi mount move mp mv nal ndr ni nmo npssc nsn nv ogv oh
	popd ps pushd pwd r rbp rcjb rcsn rd rdr ren ri rjb rm rmdir rmo rni rnp rp
	rsn rsnp rujb rv rvpa rwmi sajb sal saps sasv sbp sc scb select set shcm si
	sl sleep sls sort sp spjb spps spsv start stz sujb sv swmi tee trcm type wget
	where wjb write`)

var (
	psFunc = regexp.MustCompile(`(?i)^function\s+([\w-]+)\s*(?:\((.*?)\)\s*)?\{(.*)`)
	psSet  = regexp.MustCompile(`(?i)\$(\w+)\s*(?:[-+*]?=|\+\+|--)|foreach\s*\(\s*\$(\w+)\s+in\b`)
	psVar  = regexp.MustCompile(`\$(\w+)`)
)

// psMistakes finds what PowerShell doesn't complain about:
//   - a function with the name of an alias: the alias runs instead;
//   - a function with a variable of its own that is named like one of the
//     script's (the case doesn't matter): the functions it calls get that one;
//   - other letters than ASCII: they are read in the machine's code page.
func psMistakes(script string) []string {
	type function struct {
		name string
		vars []string
	}
	var (
		out    []string
		funcs  []function
		global = map[string]string{}
		sets   = func(line string) (vars []string) {
			for _, m := range psSet.FindAllStringSubmatch(line, -1) {
				vars = append(vars, m[1]+m[2])
			}
			return vars
		}
		names = func(line string) (vars []string) {
			for _, m := range psVar.FindAllStringSubmatch(line, -1) {
				vars = append(vars, m[1])
			}
			return vars
		}
		inFunc, inParam bool
	)
	for i, line := range strings.Split(script, "\n") {
		line = strings.TrimRight(line, " \t\r")
		if strings.IndexFunc(line, func(r rune) bool { return r > 126 }) >= 0 {
			out = append(out, fmt.Sprintf("line %d: not only ASCII", i+1))
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		var vars []string
		switch m := psFunc.FindStringSubmatch(line); {
		case inFunc:
			inFunc = line != "}"
			f := &funcs[len(funcs)-1]
			f.vars = append(f.vars, sets(line)...)
		case m != nil:
			inFunc = !strings.HasSuffix(line, "}")
			funcs = append(funcs, function{m[1], append(names(m[2]), sets(m[3])...)})
		case inParam || strings.HasPrefix(line, "param("):
			inParam = line != ")" && (inParam || !strings.HasSuffix(line, ")"))
			vars = names(line)
		default:
			vars = sets(line)
		}
		for _, v := range vars {
			global[strings.ToLower(v)] = v
		}
	}
	for _, f := range funcs {
		for _, a := range psAliases {
			if strings.EqualFold(a, f.name) {
				out = append(out, fmt.Sprintf("function %s: the alias %s runs instead", f.name, a))
			}
		}
		seen := map[string]bool{}
		for _, v := range f.vars {
			if g, ok := global[strings.ToLower(v)]; ok && !seen[v] {
				seen[v] = true
				out = append(out, fmt.Sprintf("function %s: its $%s hides the script's $%s from the functions it calls", f.name, v, g))
			}
		}
	}
	return out
}

func TestPowerShellScripts(t *testing.T) {
	// Up to 0.21.0 both mistakes were in install.ps1, and it never got past
	// its signature check.
	const old = `param(
    [Parameter(Mandatory = $true)][string]$Name
)
$P = 7
function Md($a) {
    $r = $a % $P
    return $r
}
function Add($p, $q) { return Md ($p + $q) }
function Say($name) {
    for ($i = 0; $i -lt 3; $i++) { Write-Host $name }
}
`
	want := []string{
		"function Md: the alias md runs instead",
		"function Add: its $p hides the script's $P from the functions it calls",
		"function Say: its $name hides the script's $Name from the functions it calls",
	}
	if got := psMistakes(old); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("found:\n%s", strings.Join(got, "\n"))
	}
	scripts, _ := filepath.Glob("../../deploy/*.ps1")
	more, _ := filepath.Glob("../agent/patcher/*.ps1")
	if scripts = append(scripts, more...); len(scripts) < 3 {
		t.Fatalf("scripts not found: %q", scripts)
	}
	for _, f := range scripts {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range psMistakes(string(b)) {
			t.Errorf("%s: %s", filepath.Base(f), m)
		}
	}
}
