//go:build !unix

package main

import "os"

func maxRSS(*os.ProcessState) float64 { return 0 }
