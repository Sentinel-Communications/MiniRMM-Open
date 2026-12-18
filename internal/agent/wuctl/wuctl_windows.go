package wuctl

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

const auKey = `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`

type winRegistry struct{}

func (winRegistry) Read() (Values, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, auKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return Values{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer k.Close()
	v := Values{}
	for name := range Wanted {
		n, _, err := k.GetIntegerValue(name)
		if err == nil {
			v[name] = uint32(n)
		}
	}
	return v, nil
}

func (winRegistry) Write(v Values) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, auKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	for name, n := range v {
		if err := k.SetDWordValue(name, n); err != nil {
			return err
		}
	}
	return nil
}

func (winRegistry) Delete(names []string) error {
	if len(names) == 0 {
		return nil
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, auKey, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	for _, name := range names {
		if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Ensure sets Windows Update to "download, don't install" the first time,
// and reports when its settings changed after that.
func Ensure(stateDir string) Status { return ensure(winRegistry{}, stateDir) }

// Restore puts back the Windows Update settings from before MiniRMM.
func Restore(stateDir string) error { return restore(winRegistry{}, stateDir) }
