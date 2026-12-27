package source

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"
)

// HostNamesOfIP asks a free service, without a key, which host names it has
// seen on an address. It returns nil and no error for an address the service
// does not know.
type HostNamesOfIP func(ctx context.Context, ip string) ([]string, error)

// InternetDB returns a HostNamesOfIP that asks Shodan's InternetDB at base,
// normally https://internetdb.shodan.io. The service needs no key and lists
// the host names that Shodan saw on an address.
func InternetDB(client *http.Client, base, agent string) HostNamesOfIP {
	return func(ctx context.Context, ip string) ([]string, error) {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+addr.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", agent)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusNotFound:
			return nil, nil
		case resp.StatusCode != http.StatusOK:
			return nil, fmt.Errorf("internetdb: %s", resp.Status)
		}
		var r struct {
			Hostnames []string `json:"hostnames"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
			return nil, err
		}
		return r.Hostnames, nil
	}
}
