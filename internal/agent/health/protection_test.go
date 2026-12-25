package health

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

func readProtection(t *testing.T, answer string) *api.Protection {
	t.Helper()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	p := Protection(context.Background(), func(_ context.Context, script []byte) ([]byte, error) {
		if !strings.Contains(string(script), "MSFT_MpComputerStatus") {
			t.Error("another script")
		}
		if answer == "" {
			return nil, errors.New("PowerShell took too long")
		}
		return []byte(answer), nil
	}, now)
	if !p.At.Equal(now) {
		t.Errorf("read at %v", p.At)
	}
	p.At = time.Time{}
	return p
}

func TestProtection(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		name, answer string
		want         api.Protection
		every        time.Duration
	}{
		// As Windows PowerShell writes it, with a byte order mark.
		{"Windows 11", "\ufeff" + `{"defenderError":"","systemDrive":"C:","bitlocker":true,"center":true,"others":[],
			"defender":{"mode":"Normal","service":true,"antivirus":true,"realtime":true,"tamper":true,"definitions":"1.441.2.0","definitionsAt":"2026-12-24T22:10:00Z",
			"quickScan":"2026-12-23T03:00:00Z","fullScan":"1601-01-01T00:00:00Z","threats":[]},
			"drives":[{"drive":"C:","protection":1,"conversion":1,"percent":100,"method":6,"protectors":2},{"drive":"D:","protection":0,"conversion":0,"percent":0,"method":0,"protectors":0}]}` + "\r\n",
			api.Protection{Defender: &api.Defender{On: true, Realtime: true, Tamper: true, Definitions: "1.441.2.0", DefinitionsAt: at("2026-12-24T22:10:00Z"),
				ScannedAt: at("2026-12-23T03:00:00Z"), Threats: []string{}}, OthersKnown: true, DrivesKnown: true,
				Drives: []api.DriveProtection{{Drive: "C:", System: true, State: api.DriveOn, Percent: 100, Method: "XTS-AES 128"}, {Drive: "D:", State: api.DriveOff}}}, time.Hour},
		{"real-time protection off, a threat, suspended", `{"systemDrive":"c:","bitlocker":true,"center":true,"others":[],
			"defender":{"mode":"Normal","service":true,"antivirus":true,"realtime":false,"definitionsAt":"","quickScan":"2026-12-23T03:00:00Z","fullScan":"2026-12-24T03:00:00Z","threats":["Trojan:Win32/X"]},
			"drives":[{"drive":"C:","protection":0,"conversion":1,"percent":100,"method":7,"protectors":2}]}`,
			api.Protection{Defender: &api.Defender{On: true, ScannedAt: at("2026-12-24T03:00:00Z"), Threats: []string{"Trojan:Win32/X"}}, OthersKnown: true, DrivesKnown: true,
				Drives: []api.DriveProtection{{Drive: "C:", System: true, State: api.DriveSuspended, Percent: 100, Method: "XTS-AES 256"}}}, 10 * time.Minute},
		{"another antivirus", `{"defender":{"mode":"SxS Passive Mode","service":true,"antivirus":true,"realtime":false,"threats":[]},"center":true,
			"others":[{"name":"ESET Security","state":266240},{"name":"Old","state":262160},{"name":"Snoozed","state":270352}],"bitlocker":false,"drives":[]}`,
			api.Protection{Defender: &api.Defender{On: true, Passive: true, Threats: []string{}}, OthersKnown: true,
				Others: []api.Antivirus{{Name: "ESET Security", On: true, Current: true}, {Name: "Old"}, {Name: "Snoozed"}}}, time.Hour},
		{"server without Defender", `{"defender":null,"defenderError":"Invalid namespace ","defenderService":"","center":false,"others":[],"bitlocker":false,"bitlockerError":"","drives":[]}`,
			api.Protection{}, time.Hour},
		{"client without Defender", `{"defender":null,"defenderError":"Invalid namespace ","center":true,"others":[]}`, api.Protection{OthersKnown: true}, 10 * time.Minute},
		{"Defender's service stopped", `{"defender":null,"defenderError":"0x800106ba","defenderService":"Stopped"}`, api.Protection{Defender: &api.Defender{}}, 10 * time.Minute},
		{"no answers", `{"defender":null,"defenderError":"Timed out ","defenderService":"Running","center":true,"others":[],"bitlocker":false,"bitlockerError":"Provider load failure "}`,
			api.Protection{DefenderError: "Timed out", OthersKnown: true, DrivesError: "Provider load failure"}, 30 * time.Minute},
		{"running, and says nothing", `{"defender":null,"defenderError":"","defenderService":"Running"}`, api.Protection{DefenderError: "no answer"}, 30 * time.Minute},
		{"threats not readable", `{"defender":{"mode":"Normal","service":true,"antivirus":true,"realtime":true,"threats":[],"threatsError":"Timed out "}}`,
			api.Protection{Defender: &api.Defender{On: true, Realtime: true, Threats: []string{}, ThreatsError: "Timed out"}}, 30 * time.Minute},
		{"Defender off", `{"defender":{"mode":"Not running","service":false,"antivirus":false,"realtime":false,"threats":[]},"center":false,"bitlocker":false}`,
			api.Protection{Defender: &api.Defender{Threats: []string{}}}, 10 * time.Minute},
		{"not JSON", "oops", api.Protection{Error: "PowerShell's answer is not valid: invalid character 'o' looking for beginning of value"}, 30 * time.Minute},
		{"no answer", "", api.Protection{Error: "PowerShell took too long"}, 30 * time.Minute},
	} {
		got := readProtection(t, c.answer)
		if !reflect.DeepEqual(*got, c.want) {
			t.Errorf("%s:\n%+v %+v\nwant\n%+v %+v", c.name, *got, got.Defender, c.want, c.want.Defender)
		}
		if d := ProtectionEvery(got); d != c.every {
			t.Errorf("%s: read again after %v, want %v", c.name, d, c.every)
		}
	}
	for _, c := range []struct {
		protection, conversion, protectors int
		want                               string
	}{
		{1, 1, 2, api.DriveOn}, {0, 1, 2, api.DriveSuspended}, {0, 1, -1, api.DriveSuspended}, {0, 1, 0, api.DriveWaiting}, {0, 0, 0, api.DriveOff},
		{0, 2, 0, api.DriveEncrypting}, {0, 4, 1, api.DriveEncrypting}, {0, 3, 0, api.DriveDecrypting}, {0, 5, 0, api.DriveDecrypting},
		{2, -1, -1, api.DriveLocked}, {0, -1, -1, api.DriveOff}, {1, -1, -1, api.DriveOn},
	} {
		if got := driveState(c.protection, c.conversion, c.protectors); got != c.want {
			t.Errorf("protection %d, conversion %d, protectors %d: %s, want %s", c.protection, c.conversion, c.protectors, got, c.want)
		}
	}
	// The script must not touch what opens a drive.
	for _, bad := range []string{"NumericalPassword", "RecoveryPassword", "GetKeyProtectorExternalKey", "BackupRecoveryInformation"} {
		if strings.Contains(string(protectionScript), bad) {
			t.Errorf("the script has %s", bad)
		}
	}
}
