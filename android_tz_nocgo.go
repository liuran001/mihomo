//go:build android && !cgo

package main

import (
	"os"
	"os/exec"
	"strings"
	"time"
)

// Go leaves time.Local at UTC on Android. Without cgo there is no localtime_r
// to ask, so read the system property it is based on.
func init() {
	tz := os.Getenv("TZ")
	if tz == "" {
		out, err := exec.Command("/system/bin/getprop", "persist.sys.timezone").Output()
		if err != nil {
			return
		}
		tz = strings.TrimSpace(string(out))
	}
	if tz == "" {
		return
	}
	if loc, err := time.LoadLocation(tz); err == nil {
		time.Local = loc
	}
}
