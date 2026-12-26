package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDoctorAllWell(t *testing.T) {
	e := newEnv(t)
	out, _, code := e.run("doctor", "-r", e.dns[0].Addr+","+e.dns[1].Addr, "-s", "anubis")
	if code != 0 || !strings.Contains(out, "2 of 2 work") || !strings.Contains(out, "1 answered for example.com") || !strings.Contains(out, "Ready to scan") {
		t.Errorf("%d\n%s", code, out)
	}
}

func TestDoctorFindsProblems(t *testing.T) {
	e := newEnv(t)
	refuse, down := answering(t, http.StatusUnauthorized), answering(t, http.StatusInternalServerError)
	e.app.Endpoints["bevigil"] = refuse.URL
	e.app.Endpoints["anubis"] = down.URL
	t.Setenv("SUBZADA_KEY_BEVIGIL", "top-secret-value")

	// 127.0.0.1:9 has no DNS server, so it cannot answer.
	out, _, code := e.run("doctor", "--json", "-r", e.dns[0].Addr+",127.0.0.1:9", "-s", "anubis,bevigil", "--timeout", "20s")
	if code == 0 || strings.Contains(out, "top-secret") {
		t.Fatalf("%d\n%s", code, out)
	}
	var rep doctorReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err, out)
	}
	if rep.Summary["resolvers_working"] != 1 || len(rep.Resolvers) != 2 || rep.Resolvers[1].Works {
		t.Errorf("resolvers: %+v", rep.Resolvers)
	}
	joined := strings.Join(rep.Problems, "\n")
	if !strings.Contains(joined, "bevigil refused its key") || !strings.Contains(joined, "no source answered") {
		t.Errorf("problems: %q", rep.Problems)
	}
	for _, s := range rep.Sources {
		if s.Name == "bevigil" && s.KeysSet != 1 {
			t.Errorf("bevigil: %+v", s)
		}
	}
	if rep.Keys["bevigil"] != 1 {
		t.Errorf("keys: %v", rep.Keys)
	}
	if !strings.Contains(strings.Join(rep.Advice, "\n"), "fewer than 3 resolvers") {
		t.Errorf("advice: %q", rep.Advice)
	}
}

func TestDoctorFindsMisspeltKeys(t *testing.T) {
	e := newEnv(t)
	t.Setenv("SUBZADA_KEY_SHODEN", "top-secret-value")
	out, _, code := e.run("doctor", "-r", e.dns[0].Addr+","+e.dns[1].Addr, "-s", "anubis")
	if code == 0 || strings.Contains(out, "top-secret") || !strings.Contains(out, `"shoden", which is no source`) || !strings.Contains(out, "did you mean shodan?") || !strings.Contains(out, "set for shoden (1)") {
		t.Errorf("%d\n%s", code, out)
	}
}

func TestDoctorRejectsUnknownSources(t *testing.T) {
	e := newEnv(t)
	_, errOut, code := e.run("doctor", "-r", e.dns[0].Addr, "-s", "anubiss")
	if code == 0 || !strings.Contains(errOut, "did you mean anubis?") {
		t.Errorf("%d\n%s", code, errOut)
	}
}

// answering serves only the given status, for every request.
func answering(t *testing.T, status int) *httptest.Server {
	srv := httptest.NewServer(http.RedirectHandler("/", status))
	t.Cleanup(srv.Close)
	return srv
}
