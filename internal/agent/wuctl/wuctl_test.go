package wuctl

import (
	"errors"
	"os"
	"strings"
	"testing"
)

type fakeReg struct {
	v       Values
	failSet bool
}

func (f *fakeReg) Read() (Values, error) {
	c := Values{}
	for k, v := range f.v {
		c[k] = v
	}
	return c, nil
}

func (f *fakeReg) Write(v Values) error {
	if f.failSet {
		return errors.New("access denied")
	}
	for k, n := range v {
		f.v[k] = n
	}
	return nil
}

func (f *fakeReg) Delete(names []string) error {
	for _, n := range names {
		delete(f.v, n)
	}
	return nil
}

func TestEnsureAndRestore(t *testing.T) {
	dir := t.TempDir()
	// A host whose admin set "notify before download"; the other values unset.
	reg := &fakeReg{v: Values{"AUOptions": 2, "Unrelated": 7}}
	if st := ensure(reg, dir); !st.Controlled || st.Conflict != "" {
		t.Fatalf("first ensure: %+v", st)
	}
	if !matches(reg.v) || reg.v["Unrelated"] != 7 {
		t.Fatalf("values: %v", reg.v)
	}
	// Again: nothing to do.
	if st := ensure(reg, dir); !st.Controlled {
		t.Fatalf("second ensure: %+v", st)
	}
	// Group Policy rewrites AUOptions: reported, not fought.
	reg.v["AUOptions"] = 4
	st := ensure(reg, dir)
	if st.Controlled || !strings.Contains(st.Conflict, "AUOptions=4") || reg.v["AUOptions"] != 4 {
		t.Fatalf("conflict: %+v %v", st, reg.v)
	}
	// Uninstall puts back what was there and removes what was not.
	if err := restore(reg, dir); err != nil {
		t.Fatal(err)
	}
	if len(reg.v) != 2 || reg.v["AUOptions"] != 2 || reg.v["Unrelated"] != 7 {
		t.Fatalf("restored: %v", reg.v)
	}
	if _, err := os.Stat(stateFile(dir)); !os.IsNotExist(err) {
		t.Error("state file left behind")
	}
	// Restore without a saved state does nothing.
	if err := restore(reg, dir); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureWriteFails(t *testing.T) {
	reg := &fakeReg{v: Values{}, failSet: true}
	if st := ensure(reg, t.TempDir()); st.Controlled || !strings.Contains(st.Conflict, "access denied") {
		t.Fatalf("%+v", st)
	}
}
