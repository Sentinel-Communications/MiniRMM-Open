package health

import (
	"context"
	"errors"
	"testing"
	"time"
)

const sata = `{"model_name":"Samsung SSD 870 EVO 1TB","serial_number":"S6PXNM0T123456","smart_status":{"passed":true},
"temperature":{"current":31},"ata_smart_attributes":{"table":[{"id":5,"raw":{"value":0}},{"id":9,"raw":{"value":12000}},{"id":197,"raw":{"value":2}}]}}`

const nvme = `{"model_name":"WD Blue SN570","serial_number":"22123X","smart_status":{"passed":false},"temperature":{"current":44},
"nvme_smart_health_information_log":{"percentage_used":97,"media_errors":3}}`

func TestRead(t *testing.T) {
	run := func(_ context.Context, args ...string) ([]byte, int, error) {
		switch args[len(args)-1] {
		case "-j": // --scan -j
			return []byte(`{"devices":[{"name":"/dev/sda","type":"sat"},{"name":"/dev/nvme0","type":"nvme"},{"name":"/dev/bus/0","type":"megaraid,0"},{"name":"/dev/sdb","type":"sat"}]}`), 0, nil
		case "/dev/sda", "/dev/bus/0":
			return []byte(sata), 0, nil
		case "/dev/nvme0":
			return []byte(nvme), 8, nil
		}
		return []byte(`{"smartctl":{"messages":[{"string":"Unknown USB bridge","severity":"error"}]}}`), 1, nil
	}
	r := Read(context.Background(), run, time.Now())
	if r.Error != "" || len(r.Disks) != 3 {
		t.Fatalf("%+v", r)
	}
	if d := r.Disks[0]; !d.Passed || d.TempC != 31 || d.Pending != 2 || d.Reallocated != 0 || d.WearPct != -1 || d.Note != "" {
		t.Errorf("sata %+v", d)
	}
	if d := r.Disks[1]; d.Passed || d.WearPct != 97 || d.MediaErrors != 3 || d.Pending != -1 {
		t.Errorf("nvme %+v", d)
	}
	if d := r.Disks[2]; !d.Passed || d.Note != "no SMART result: Unknown USB bridge" {
		t.Errorf("usb %+v", d)
	}
	r = Read(context.Background(), func(context.Context, ...string) ([]byte, int, error) { return nil, 0, errNoSmartctl }, time.Now())
	if !errors.Is(errNoSmartctl, errNoSmartctl) || r.Error == "" || r.Disks != nil {
		t.Errorf("%+v", r)
	}
}
