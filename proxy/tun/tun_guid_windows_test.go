//go:build windows

package tun

import (
	"crypto/md5"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestAdapterGUID(t *testing.T) {
	id := md5.Sum([]byte("xray0"))
	byName := *(*windows.GUID)(unsafe.Pointer(&id[0]))
	given := windows.GUID{Data1: 0x12345678, Data2: 0x9abc, Data3: 0x5def, Data4: [8]byte{0x80, 1, 2, 3, 4, 5, 6, 7}}
	for env, want := range map[string]windows.GUID{"": byName, "nonsense": byName, given.String(): given} {
		t.Setenv(tunGUIDEnvKey, env)
		if got := adapterGUID("xray0"); got != want {
			t.Errorf("%q: %s, want %s", env, got, want)
		}
	}
}
