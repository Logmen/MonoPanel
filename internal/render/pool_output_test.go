package render

import "testing"

func TestPoolOutputOff(t *testing.T) {
	for in, want := range map[string]string{
		"[a]\ncatch_workers_output = yes\npm = static\n":                                   "[a]\ncatch_workers_output = no\npm = static\n",
		"[a]\n\tcatch_workers_output=On ; for the logs\n[b]\ncatch_workers_output = \"1\"": "[a]\ncatch_workers_output = no\n[b]\ncatch_workers_output = no",
		"[a]\n; catch_workers_output = yes\ndecorate_workers_output = no\n":                "[a]\n; catch_workers_output = yes\ndecorate_workers_output = no\n",
	} {
		if got := PoolOutputOff(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}
