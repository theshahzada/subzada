// Command bench compares Subzada with other subdomain tools in a way that
// anyone can repeat.
//
//	go run ./scripts/bench lab  [options]   ground truth on this machine
//	go run ./scripts/bench discover [options]   an invented organization
//	go run ./scripts/bench names [options]   guessing names of real organizations
//	go run ./scripts/bench real [options]   real domains, checked independently
//
// "discover" gives builds of Subzada some hosts of an invented organization,
// mixed with wrong names, and counts which of the rest they find, with good and
// with faulty resolvers. Nothing leaves the machine.
//
// "lab" starts a DNS server and a web server on the loopback interface, with a
// zone whose every answer is known: live hosts, names that do not exist, a
// wildcard zone and an alias to a missing host. Subzada checks the names, and
// Subzada and httpx probe them, and both are scored against the truth. Nothing
// leaves the machine.
//
// "real" runs each tool on domains that you may scan, in its passive mode,
// collects every name it reports and checks all of them with a separate DNS
// client against several public resolvers, so that no tool judges itself.
//
// Both write results.json and results.md to the -out directory and print the
// table. Tools that are not installed are skipped and listed as such.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "noop" {
		return // used as an empty source plugin in the lab
	}
	if len(os.Args) > 2 && os.Args[1] == "emit" { // the source of the techniques lab
		if err := emit(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "bench:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: bench lab|discover|techniques|names|verify|real [options]; bench lab -h for the options")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "lab":
		err = lab(os.Args[2:])
	case "discover":
		err = discover(os.Args[2:])
	case "techniques":
		err = techniques(os.Args[2:])
	case "names":
		err = realNames(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	case "real":
		err = real(os.Args[2:])
	default:
		err = fmt.Errorf("unknown mode %q: use lab, discover, techniques, names, verify or real", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}
