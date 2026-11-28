package report

import "github.com/natori-hrj/vintar/internal/decision"

// Each variant projects one validated facts category into the v1 report.
type publicFacts interface {
	reportFacts()
}

type operationalFacts struct {
	Category  string `json:"category"`
	Condition string `json:"condition"`
	Kind      string `json:"probe_kind"`
	Sequence  int    `json:"sequence"`
	Stage     string `json:"stage"`
	Status    *int   `json:"status_code,omitempty"`
}

type responseFacts struct {
	Category             string         `json:"category"`
	NormalizationApplied bool           `json:"normalization_applied"`
	NormalizedEchoCount  int64          `json:"normalized_echo_count"`
	UnstablePairs        []unstablePair `json:"unstable_pairs"`
}

type unstablePair struct {
	FirstChangedSize  *int64 `json:"first_changed_size,omitempty"`
	Localization      string `json:"localization"`
	PrefixSize        *int64 `json:"prefix_size,omitempty"`
	Kind              string `json:"probe_kind"`
	SecondChangedSize *int64 `json:"second_changed_size,omitempty"`
	SuffixSize        *int64 `json:"suffix_size,omitempty"`
}

type confirmationFacts struct {
	Category                   string   `json:"category"`
	CrossPhaseMismatchedKinds  []string `json:"cross_phase_mismatched_kinds"`
	MismatchedRelations        []string `json:"mismatched_relations"`
	UnreproducedPredicatePairs []string `json:"unreproduced_predicate_pairs"`
	UnstableRepeatKinds        []string `json:"unstable_repeat_kinds"`
}

type timingFacts struct {
	CandidateMarginMet  *bool    `json:"candidate_margin_met,omitempty"`
	CandidateMedianMet  *bool    `json:"candidate_median_met,omitempty"`
	Category            string   `json:"category"`
	InstabilityCauses   []string `json:"instability_causes"`
	NoDelayConditionMet *bool    `json:"no_delay_condition_met,omitempty"`
}

func (operationalFacts) reportFacts()  {}
func (responseFacts) reportFacts()     {}
func (confirmationFacts) reportFacts() {}
func (timingFacts) reportFacts()       {}

func factStrings(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}

func projectFacts(f decision.Facts) publicFacts {
	switch {
	case f.Operational != nil:
		v := f.Operational
		return operationalFacts{
			Category: "operational", Condition: v.Condition, Kind: v.Kind,
			Sequence: v.Sequence, Stage: v.Stage, Status: v.StatusCode,
		}
	case f.Response != nil:
		v := f.Response
		pairs := make([]unstablePair, 0, len(v.UnstablePairs))
		for _, p := range v.UnstablePairs {
			pairs = append(pairs, unstablePair{
				Localization: p.Localization, Kind: p.Kind,
				PrefixSize: p.PrefixSize, SuffixSize: p.SuffixSize,
				FirstChangedSize: p.FirstChangedSize, SecondChangedSize: p.SecondChangedSize,
			})
		}
		return responseFacts{"response_dynamics", v.NormalizationApplied, v.NormalizedEchoCount, pairs}
	case f.Confirmation != nil:
		v := f.Confirmation
		return confirmationFacts{
			Category:                   "confirmation_relation",
			CrossPhaseMismatchedKinds:  factStrings(v.CrossPhaseMismatchedKinds),
			MismatchedRelations:        factStrings(v.MismatchedRelations),
			UnreproducedPredicatePairs: factStrings(v.UnreproducedPredicatePairs),
			UnstableRepeatKinds:        factStrings(v.UnstableRepeatKinds),
		}
	case f.Timing != nil:
		v := f.Timing
		return timingFacts{
			Category: "timing_dynamics", InstabilityCauses: factStrings(v.InstabilityCauses),
			CandidateMarginMet: v.CandidateMarginMet, CandidateMedianMet: v.CandidateMedianMet,
			NoDelayConditionMet: v.NoDelayConditionMet,
		}
	default:
		return nil
	}
}
