//go:build e2e && linux

package e2e

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const metricsPort = 9101

// TestMetrics: the metrics endpoint answers members over qnet and nobody
// else. R is an open relay, A and B closed members; R and A serve metrics,
// B does not. X is a neighbour on the outer network, not a member, with a
// route to the internal network through R's outer address.
func TestMetrics(t *testing.T) {
	r := member(t, "r", "10.77.0.1", true)
	r.relay, r.relayPeer, r.metrics = true, true, true
	a := member(t, "a", "10.77.0.2", false)
	a.metrics = true
	b := member(t, "b", "10.77.0.3", false)
	x := &node{name: "x"}
	network(t, r, a, b, x)
	r.configure(a, b)
	a.configure(r, b)
	b.configure(r, a)
	for _, n := range []*node{r, a, b} {
		n.start()
	}
	a.reach(b, 30*time.Second)

	rURL := fmt.Sprintf("http://%s:%d/metrics", r.inner, metricsPort)
	aURL := fmt.Sprintf("http://%s:%d/metrics", a.inner, metricsPort)

	// A scrapes R over qnet.
	out := scrape(t, a, rURL)
	for _, want := range []string{
		fmt.Sprintf(`qnet_info{interface="%s",key="%s",address="%s/24",`, r.ifname, r.pub, r.inner),
		fmt.Sprintf(`qnet_peer_state{peer="a",peer_key="%s",state="up"} 1`, a.pub),
		fmt.Sprintf(`qnet_peer_state{peer="b",peer_key="%s",state="up"} 1`, b.pub),
		"qnet_forwarded_packets_total ",
		fmt.Sprintf(`qnet_peer_rtt_seconds{peer="a",peer_key="%s"} `, a.pub),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("r's metrics lack %s", want)
		}
	}
	if s := r.show(); s.Metrics != fmt.Sprintf("%s:%d", r.inner, metricsPort) {
		t.Errorf("r: show metrics = %q", s.Metrics)
	}

	// Counters move with traffic.
	txSeries := fmt.Sprintf(`qnet_peer_transmit_packets_total{peer="a",peer_key="%s"}`, a.pub)
	before := value(t, out, txSeries)
	for range 5 {
		r.ping(a.inner)
	}
	if after := value(t, scrape(t, a, rURL), txSeries); after < before+5 {
		t.Errorf("r: packets to a %d -> %d after 5 pings", before, after)
	}

	// A's metrics, read by R: B is reached through the relay.
	out = scrape(t, r, aURL)
	for _, want := range []string{
		fmt.Sprintf(`qnet_peer_state{peer="b",peer_key="%s",state="relayed"} 1`, b.pub),
		fmt.Sprintf(`qnet_peer_info{peer="b",peer_key="%s",endpoint="",via="r",punched="false"} 1`, b.pub),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("a's metrics lack %s", want)
		}
	}
	if strings.Contains(out, `qnet_peer_rtt_seconds{peer="b",`) {
		t.Error("a's metrics have an RTT for b, which it reaches only through the relay")
	}

	// Through the relay: B scrapes A.
	scrape(t, b, aURL)

	// Nothing listens on the outer address.
	if code := curl(a, fmt.Sprintf("http://%s:%d/metrics", r.outer, metricsPort)); code != 7 {
		t.Errorf("r's outer address: curl exit %d, want 7 (connection refused)", code)
	}

	// X routes to R's internal address through R's outer one. The kernel
	// takes the connection in (a local address, any interface), and the
	// daemon closes it before answering: curl sees the connection made and
	// then an empty reply or a reset, not a refusal.
	x.sh("ip", "route", "add", "10.77.0.0/24", "via", r.outer)
	switch code := curl(x, rURL); code {
	case 52, 56: // empty reply, connection reset
	case 0:
		t.Fatal("x, outside the network, read r's metrics")
	default:
		t.Fatalf("x: curl exit %d, want 52 or 56 (connected, then closed)", code)
	}

	// B has no MetricsPort: nothing listens.
	if l := strings.TrimSpace(b.sh("ss", "-Htln")); l != "" {
		t.Errorf("b listens on TCP without MetricsPort:\n%s", l)
	}
	if s := b.show(); s.Metrics != "" {
		t.Errorf("b: show metrics = %q", s.Metrics)
	}
}

// curl fetches url from n and returns curl's exit code.
func curl(n *node, url string) int {
	err := n.exec("curl", "-s", "-o", "/dev/null", "-m", "5", url).Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if err != nil {
		n.t.Fatalf("%s: curl: %v", n.name, err)
	}
	return 0
}

// scrape reads url from n and checks the answer.
func scrape(t *testing.T, n *node, url string) string {
	t.Helper()
	out := n.sh("curl", "-s", "-f", "-m", "5", "-D", "/dev/stderr", url)
	if !strings.Contains(out, "Content-Type: text/plain; version=0.0.4; charset=utf-8") {
		t.Fatalf("%s: %s: no text format content type:\n%.300s", n.name, url, out)
	}
	return out
}

// value returns the value of a series in a scrape.
func value(t *testing.T, out, series string) uint64 {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			var n uint64
			if _, err := fmt.Sscan(v, &n); err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			return n
		}
	}
	t.Fatalf("no series %s", series)
	return 0
}
