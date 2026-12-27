//go:build lab

package main

import "os"

// transferPort lets the benchmark lab offer zone transfers on this computer.
// Released builds do not have this setting, because it also lifts the ban on
// private addresses for transfers.
func transferPort() string { return os.Getenv("SUBZADA_LAB_AXFR_PORT") }
