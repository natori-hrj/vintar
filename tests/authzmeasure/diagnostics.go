package main

import (
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/natori-hrj/vintar/internal/execution"
)

// Variable runtime diagnostics never participate in the canonical artifact.
type diagnostics struct {
	latency []time.Duration
	waits   int
}

func (d *diagnostics) observe(o execution.AuthorizationObservation) {
	if o.Paced {
		d.waits++
	}
	if o.Elapsed > 0 {
		d.latency = append(d.latency, o.Elapsed)
	}
}

func (d *diagnostics) print(w io.Writer, elapsed time.Duration, a artifact) {
	slices.Sort(d.latency)
	percentile := func(p int) time.Duration {
		if len(d.latency) == 0 {
			return 0
		}
		return d.latency[(len(d.latency)*p+99)/100-1]
	}
	fmt.Fprintf(w, "duration=%s p50=%s p95=%s pacing_waits=%d\n", elapsed, percentile(50), percentile(95), d.waits)
	categories := map[string]int{}
	outcomes := map[string]int{}
	for _, s := range a.Scenarios {
		for _, c := range s.Cells {
			categories[c.Category] += c.Dispatched
			outcomes[c.Category+"/"+c.Credential+"/"+c.Reason]++
		}
	}
	fmt.Fprintf(w, "requests_by_category=%v\noutcomes=%v\n", categories, outcomes)
}
