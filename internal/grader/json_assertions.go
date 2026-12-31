package grader

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bonjoski/ardent/internal/suite"
)

func gradeJSONSchema(rawOutput string, cfg suite.GraderConfig) (*GradeVerdict, error) {
	if len(rawOutput) > MaxJSONOutputBytes {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: fmt.Sprintf("JSON output exceeds %d byte cap", MaxJSONOutputBytes),
		}, nil
	}
	if len(cfg.JSONAssertions) > 0 {
		if err := suite.ValidateJSONAssertions(cfg.JSONAssertions); err != nil {
			return &GradeVerdict{
				Passed:        false,
				ExitCode:      2,
				FailureReason: truncateUTF8(fmt.Sprintf("invalid json_assertions config: %v", err), MaxJSONAssertionErrorBytes),
			}, err
		}
	}
	extracted, extErr := extractJSONObject(rawOutput)
	if extErr != nil {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: truncateUTF8(extErr.Error(), MaxJSONAssertionErrorBytes),
		}, nil
	}
	obj, err := decodeStrictJSONObject(extracted)
	if err != nil {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: truncateUTF8(fmt.Sprintf("invalid JSON output: %v", err), MaxJSONAssertionErrorBytes),
		}, nil
	}
	var missing []string
	for _, k := range cfg.RequiredJSONKeys {
		v, ok := obj[k]
		if !ok || v == nil {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: truncateUTF8(fmt.Sprintf("missing required JSON keys: %s", strings.Join(missing, ", ")), MaxJSONAssertionErrorBytes),
		}, nil
	}
	if len(cfg.JSONAssertions) > 0 {
		if reason := evaluateJSONAssertions(obj, cfg.JSONAssertions); reason != "" {
			return &GradeVerdict{
				Passed:        false,
				ExitCode:      1,
				FailureReason: reason,
			}, nil
		}
	}
	return &GradeVerdict{Passed: true, ExitCode: 0}, nil
}

func decodeStrictJSONObject(raw string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("expected top-level JSON object")
	}
	obj, err := readStrictJSONObject(dec, 1)
	if err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("unexpected trailing data after JSON object")
	}
	return obj, nil
}

func readStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONNestingDepth {
		return nil, fmt.Errorf("JSON nesting exceeds depth %d", maxJSONNestingDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); ok {
		switch d {
		case '{':
			return readStrictJSONObject(dec, depth)
		case '[':
			return readStrictJSONArray(dec, depth)
		default:
			return nil, fmt.Errorf("unexpected delimiter %q", d)
		}
	}
	return tok, nil
}

func readStrictJSONObject(dec *json.Decoder, depth int) (map[string]any, error) {
	if depth > maxJSONNestingDepth {
		return nil, fmt.Errorf("JSON nesting exceeds depth %d", maxJSONNestingDepth)
	}
	obj := make(map[string]any)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := kTok.(string)
		if !ok {
			return nil, errors.New("expected string object key")
		}
		if _, dup := obj[key]; dup {
			return nil, fmt.Errorf("duplicate JSON object key %s", previewJSONValue(key))
		}
		val, err := readStrictJSONValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		obj[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, errors.New("expected closing '}'")
	}
	return obj, nil
}

func readStrictJSONArray(dec *json.Decoder, depth int) ([]any, error) {
	if depth > maxJSONNestingDepth {
		return nil, fmt.Errorf("JSON nesting exceeds depth %d", maxJSONNestingDepth)
	}
	arr := make([]any, 0)
	for dec.More() {
		val, err := readStrictJSONValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		arr = append(arr, val)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != ']' {
		return nil, errors.New("expected closing ']'")
	}
	return arr, nil
}

func evaluateJSONAssertions(obj map[string]any, assertions []suite.JSONAssertion) string {
	targetByPath := make(map[string]string)
	for i, a := range assertions {
		val, err := resolveJSONPath(obj, a.Path)
		if err != nil {
			return formatJSONAssertionFailure(i, a.Path, err.Error())
		}
		if val == nil {
			return formatJSONAssertionFailure(i, a.Path, "value is null")
		}
		if a.Type != "" {
			gotType := jsonTypeName(val)
			if gotType != a.Type {
				return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("expected type %s, got %s", a.Type, gotType))
			}
		}
		if a.Equals != nil && !jsonValuesEqual(val, a.Equals, a.CaseInsensitive) {
			return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("expected equals %s, got %s", previewJSONValue(a.Equals), previewJSONValue(val)))
		}
		if len(a.In) > 0 {
			matched := false
			for _, item := range a.In {
				if jsonValuesEqual(val, item, a.CaseInsensitive) {
					matched = true
					break
				}
			}
			if !matched {
				return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("value %s not in allowed set %s", previewJSONValue(val), previewJSONValue(a.In)))
			}
		}
		if a.Contains != "" || a.NotContains != "" || a.Regex != "" {
			target, cached := targetByPath[a.Path]
			if !cached {
				var tErr error
				target, tErr = assertionTargetString(val)
				if tErr != nil {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("serialize value: %v", tErr))
				}
				targetByPath[a.Path] = target
			}
			if a.Contains != "" {
				ok, mErr := matchContains(target, a.Contains, a.CaseInsensitive)
				if mErr != nil {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("invalid contains match: %v", mErr))
				}
				if !ok {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("expected value to contain %s", previewJSONValue(a.Contains)))
				}
			}
			if a.NotContains != "" {
				ok, mErr := matchContains(target, a.NotContains, a.CaseInsensitive)
				if mErr != nil {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("invalid not_contains match: %v", mErr))
				}
				if ok {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("expected value not to contain %s", previewJSONValue(a.NotContains)))
				}
			}
			if a.Regex != "" {
				pat := a.Regex
				if a.CaseInsensitive {
					pat = "(?i)" + pat
				}
				re, err := regexp.Compile(pat)
				if err != nil {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("invalid regex: %v", err))
				}
				if !re.MatchString(target) {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("value %s did not match regex %s", previewJSONValue(target), previewJSONValue(a.Regex)))
				}
			}
		}
		if a.MinLen != nil || a.MaxLen != nil {
			n, ok := jsonValueLen(val)
			if !ok {
				return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("min_len/max_len requires string or array, got %s", jsonTypeName(val)))
			}
			if a.MinLen != nil && n < *a.MinLen {
				return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("length %d is less than min_len %d", n, *a.MinLen))
			}
			if a.MaxLen != nil && n > *a.MaxLen {
				return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("length %d exceeds max_len %d", n, *a.MaxLen))
			}
		}
	}
	return ""
}

func matchContains(target, needle string, caseInsensitive bool) (bool, error) {
	if !caseInsensitive {
		return strings.Contains(target, needle), nil
	}
	// Use RE2 (?i) with QuoteMeta so contains/not_contains shares Unicode simple-fold semantics with EqualFold and regex.
	re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(needle))
	if err != nil {
		return false, err
	}
	return re.MatchString(target), nil
}

func resolveJSONPath(root map[string]any, path string) (any, error) {
	var cur any = root
	for _, seg := range strings.Split(path, ".") {
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[seg]
			if !ok {
				return nil, fmt.Errorf("missing key %q", seg)
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || strconv.Itoa(idx) != seg || idx >= len(node) {
				return nil, fmt.Errorf("array index %q invalid or out of bounds (len=%d)", seg, len(node))
			}
			cur = node[idx]
		default:
			return nil, fmt.Errorf("cannot traverse %s at segment %q", jsonTypeName(cur), seg)
		}
	}
	return cur, nil
}

func jsonTypeName(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number:
		if _, ok := parseBoundedRat(x.String()); !ok {
			return "invalid-number"
		}
		return "number"
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return "invalid-number"
		}
		return "number"
	case int, int64, uint64:
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return fmt.Sprintf("%T", v)
	}
}

func jsonValueLen(v any) (int, bool) {
	switch x := v.(type) {
	case string:
		return utf8.RuneCountInString(x), true
	case []any:
		return len(x), true
	default:
		return 0, false
	}
}

func assertionTargetString(v any) (string, error) {
	if s, ok := v.(string); ok {
		return s, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func parseBoundedRat(s string) (*big.Rat, bool) {
	if s == "" || len(s) > maxJSONNumberLiteralBytes {
		return nil, false
	}
	if expIdx := strings.IndexAny(s, "eE"); expIdx >= 0 {
		expVal, err := strconv.Atoi(s[expIdx+1:])
		if err != nil || expVal > 308 || expVal < -maxJSONNumberAbsExp {
			return nil, false
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, false
	}
	r, ok := new(big.Rat).SetString(s)
	return r, ok
}

func toBoundedRat(v any) (*big.Rat, bool) {
	switch n := v.(type) {
	case int:
		return new(big.Rat).SetInt64(int64(n)), true
	case int64:
		return new(big.Rat).SetInt64(n), true
	case uint64:
		return new(big.Rat).SetUint64(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return nil, false
		}
		// Format via shortest decimal round-trip so YAML 0.1 matches JSON 0.1 (1/10, not binary float64 rational).
		return parseBoundedRat(strconv.FormatFloat(n, 'g', -1, 64))
	case json.Number:
		return parseBoundedRat(n.String())
	default:
		return nil, false
	}
}

func jsonNumbersEqual(a, b any) bool {
	ra, okA := toBoundedRat(a)
	rb, okB := toBoundedRat(b)
	return okA && okB && ra.Cmp(rb) == 0
}

func jsonValuesEqual(got, want any, caseInsensitive bool) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	switch w := want.(type) {
	case string:
		g, ok := got.(string)
		if !ok {
			return false
		}
		if caseInsensitive {
			return strings.EqualFold(g, w)
		}
		return g == w
	case bool:
		g, ok := got.(bool)
		return ok && g == w
	case json.Number, int, int64, uint64, float64:
		return jsonNumbersEqual(got, w)
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for i := range w {
			if !jsonValuesEqual(g[i], w[i], caseInsensitive) {
				return false
			}
		}
		return true
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for k, wv := range w {
			gv, exists := g[k]
			if !exists || !jsonValuesEqual(gv, wv, caseInsensitive) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func formatJSONAssertionFailure(idx int, path, detail string) string {
	return truncateUTF8(fmt.Sprintf("json_assertions[%d] (%s): %s", idx, path, detail), MaxJSONAssertionErrorBytes)
}

func isForbiddenControlOrBidi(r rune) bool {
	if unicode.IsControl(r) {
		return true
	}
	switch r {
	case 0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069:
		return true
	}
	return false
}

func previewJSONValue(v any) string {
	if s, ok := v.(string); ok {
		v = truncateUTF8(s, maxJSONValuePreviewBytes*2)
	}
	raw, err := json.Marshal(v)
	var s string
	if err != nil {
		s = fmt.Sprintf("%v", v)
	} else {
		s = string(raw)
	}
	var b strings.Builder
	maxOut := maxJSONValuePreviewBytes
	if len(s) < maxOut {
		maxOut = len(s)
	}
	b.Grow(maxOut)
	for _, r := range s {
		if isForbiddenControlOrBidi(r) {
			if b.Len()+1 > maxJSONValuePreviewBytes {
				break
			}
			b.WriteByte(' ')
			continue
		}
		rw := utf8.RuneLen(r)
		if rw < 0 {
			rw = 1
		}
		if b.Len()+rw > maxJSONValuePreviewBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func extractJSONObject(s string) (string, error) {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "```") {
		lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
		closeIdx := -1
		for i := 1; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "```" {
				closeIdx = i
				break
			}
		}
		if closeIdx < 0 {
			return "", errors.New("unclosed markdown code fence in JSON output")
		}
		for _, tail := range lines[closeIdx+1:] {
			if strings.TrimSpace(tail) != "" {
				return "", errors.New("unexpected trailing content after JSON code fence")
			}
		}
		trimmed = strings.TrimSpace(strings.Join(lines[1:closeIdx], "\n"))
	}
	start := strings.IndexByte(trimmed, '{')
	if start < 0 {
		return "", errors.New("no JSON object found in model output")
	}
	return trimmed[start:], nil
}
