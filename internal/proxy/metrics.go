package proxy

import (
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Metrics is a minimal Prometheus-text-format counter set.
type Metrics struct {
	mu       sync.Mutex
	requests map[string]uint64
	seconds  map[string]float64
}

// NewMetrics creates an empty Metrics.
func NewMetrics() *Metrics {
	return &Metrics{requests: map[string]uint64{}, seconds: map[string]float64{}}
}

func (m *Metrics) observe(op string, status int, injected bool, d time.Duration) {
	if op == "" {
		op = "Unknown"
	}
	k := fmt.Sprintf(`operation=%q,code="%d",ssec_injected="%t"`, op, status, injected)
	m.mu.Lock()
	m.requests[k]++
	m.seconds[k] += d.Seconds()
	m.mu.Unlock()
}

// ServeHTTP writes metrics in Prometheus text format.
func (m *Metrics) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	keys := make([]string, 0, len(m.requests))
	requests := make(map[string]uint64, len(m.requests))
	seconds := make(map[string]float64, len(m.seconds))
	for k, v := range m.requests {
		keys = append(keys, k)
		requests[k] = v
	}
	for k, v := range m.seconds {
		seconds[k] = v
	}
	m.mu.Unlock()

	sort.Strings(keys)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintln(w, "# TYPE ssecs3proxy_requests_total counter")
	for _, k := range keys {
		fmt.Fprintf(w, "ssecs3proxy_requests_total{%s} %d\n", k, requests[k])
	}
	fmt.Fprintln(w, "# TYPE ssecs3proxy_request_duration_seconds_sum counter")
	for _, k := range keys {
		fmt.Fprintf(w, "ssecs3proxy_request_duration_seconds_sum{%s} %g\n", k, seconds[k])
	}
}
