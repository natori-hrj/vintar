package cli

import (
	"bytes"
	"sort"
	"strings"
)

const (
	minEchoValueBytes  = 3
	echoContextBytes   = 16
	maxEchoOccurrences = 64
	maxEchoSearchWork  = 256
)

var echoPlaceholder = []byte("\x00VINTAR_BOOLEAN_ECHO\x00")

type echoInput struct {
	body  []byte
	value string
}

type normalizedEcho struct {
	body  []byte
	count int
}

type echoOccurrence struct {
	start, end     int
	prefix, suffix []byte
}

func echoVariants(value string) [][]byte {
	raw := []byte(value)
	escaped := []byte(strings.ReplaceAll(value, "'", "&#39;"))
	if bytes.Equal(raw, escaped) {
		return [][]byte{raw}
	}
	return [][]byte{raw, escaped}
}

func echoOccurrences(item echoInput) ([]echoOccurrence, bool) {
	if len([]byte(item.value)) < minEchoValueBytes {
		return nil, true
	}
	var found []echoOccurrence
	for _, variant := range echoVariants(item.value) {
		for start := 0; ; {
			index := bytes.Index(item.body[start:], variant)
			if index < 0 {
				break
			}
			if len(found) >= maxEchoOccurrences {
				return nil, false
			}
			index += start
			end := index + len(variant)
			found = append(found, echoOccurrence{index, end, append([]byte(nil), item.body[max(0, index-echoContextBytes):index]...), append([]byte(nil), item.body[end:min(len(item.body), end+echoContextBytes)]...)})
			start = end
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].start < found[j].start })
	return found, true
}

func sameEchoContexts(found []echoOccurrence, contexts [][2][]byte) bool {
	if len(found) != len(contexts) {
		return false
	}
	for n := range found {
		if !bytes.Equal(found[n].prefix, contexts[n][0]) || !bytes.Equal(found[n].suffix, contexts[n][1]) {
			return false
		}
	}
	return true
}

func boundShortEchoOccurrences(item echoInput, contexts [][2][]byte) ([]echoOccurrence, bool) {
	if len(contexts) > maxEchoOccurrences {
		return nil, false
	}
	var found []echoOccurrence
	cursor := 0
	work := 0
	for _, context := range contexts {
		var matches []echoOccurrence
		for _, variant := range echoVariants(item.value) {
			needle := append(append(append([]byte(nil), context[0]...), variant...), context[1]...)
			for start := 0; ; {
				work++
				if work > maxEchoSearchWork {
					return nil, false
				}
				index := bytes.Index(item.body[start:], needle)
				if index < 0 {
					break
				}
				index += start
				valueStart := index + len(context[0])
				if valueStart >= cursor {
					matches = append(matches, echoOccurrence{valueStart, valueStart + len(variant), context[0], context[1]})
				}
				start = index + len(needle)
			}
		}
		if len(matches) != 1 {
			return nil, true
		}
		found = append(found, matches[0])
		cursor = matches[0].end
	}
	return found, true
}

func normalizeContextBoundEchoes(inputs []echoInput) []normalizedEcho {
	unchanged := func() []normalizedEcho {
		out := make([]normalizedEcho, len(inputs))
		for n := range inputs {
			out[n].body = inputs[n].body
		}
		return out
	}
	var eligible []int
	for n, item := range inputs {
		if len([]byte(item.value)) >= minEchoValueBytes {
			eligible = append(eligible, n)
		}
	}
	if len(eligible) == 0 {
		return unchanged()
	}
	located := make([][]echoOccurrence, len(inputs))
	for _, n := range eligible {
		var ok bool
		located[n], ok = echoOccurrences(inputs[n])
		if !ok {
			return unchanged()
		}
	}
	reference := located[eligible[0]]
	if len(reference) == 0 {
		return unchanged()
	}
	contexts := make([][2][]byte, len(reference))
	for n := range reference {
		contexts[n] = [2][]byte{reference[n].prefix, reference[n].suffix}
	}
	for _, n := range eligible {
		if !sameEchoContexts(located[n], contexts) {
			return unchanged()
		}
	}
	shortValues := map[string]struct{}{}
	for n := range inputs {
		if len([]byte(inputs[n].value)) >= minEchoValueBytes {
			continue
		}
		var ok bool
		located[n], ok = boundShortEchoOccurrences(inputs[n], contexts)
		if !ok {
			return unchanged()
		}
		if !sameEchoContexts(located[n], contexts) {
			return unchanged()
		}
		shortValues[inputs[n].value] = struct{}{}
	}
	if len(shortValues) > 1 {
		return unchanged()
	}
	replacement := echoPlaceholder
	for value := range shortValues {
		replacement = []byte(value)
	}
	out := make([]normalizedEcho, len(inputs))
	for n, item := range inputs {
		var body bytes.Buffer
		cursor := 0
		for _, occurrence := range located[n] {
			body.Write(item.body[cursor:occurrence.start])
			body.Write(replacement)
			cursor = occurrence.end
		}
		body.Write(item.body[cursor:])
		out[n] = normalizedEcho{body: body.Bytes(), count: len(located[n])}
		if bytes.Equal(out[n].body, item.body) {
			out[n].count = 0
		}
	}
	return out
}
