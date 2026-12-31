package suite

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// UnmarshalYAML strictly enforces known fields, rejects duplicate keys, and forbids explicit equals: null.
func (a *JSONAssertion) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("json_assertions entry must be a mapping")
	}
	allowed := map[string]bool{
		"path":             true,
		"type":             true,
		"equals":           true,
		"in":               true,
		"contains":         true,
		"not_contains":     true,
		"regex":            true,
		"min_len":          true,
		"max_len":          true,
		"case_insensitive": true,
	}
	seen := make(map[string]bool, len(value.Content)/2)
	for i := 0; i+1 < len(value.Content); i += 2 {
		kNode, vNode := value.Content[i], value.Content[i+1]
		if kNode.Kind != yaml.ScalarNode || kNode.Tag != "!!str" {
			return fmt.Errorf("json_assertions key must be a string")
		}
		key := kNode.Value
		if !allowed[key] {
			return fmt.Errorf("field %s not found in type suite.JSONAssertion", key)
		}
		if seen[key] {
			return fmt.Errorf("duplicate json_assertions field %q", key)
		}
		seen[key] = true
		if key == "equals" {
			target := vNode
			for hops := 0; target != nil && target.Kind == yaml.AliasNode && target.Alias != nil && hops < 16; hops++ {
				target = target.Alias
			}
			if target != nil && target.Kind == yaml.AliasNode {
				return fmt.Errorf("json_assertions equals alias chain exceeds 16 hops")
			}
			if target != nil && target.Kind == yaml.ScalarNode && target.Tag == "!!null" {
				return fmt.Errorf("json_assertions equals must not be explicit null")
			}
		}
	}
	type rawJSONAssertion JSONAssertion
	var raw rawJSONAssertion
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*a = JSONAssertion(raw)
	return nil
}

// ValidateJSONAssertionPath validates a dot-separated ASCII JSON assertion path.
func ValidateJSONAssertionPath(p string) error {
	if !jsonAssertionPathRe.MatchString(p) {
		return fmt.Errorf("invalid json_assertions path %q (must match ^[a-zA-Z0-9_.-]{1,128}$)", p)
	}
	if strings.HasPrefix(p, ".") || strings.HasSuffix(p, ".") || strings.Contains(p, "..") {
		return fmt.Errorf("invalid json_assertions path %q (leading/trailing '.' or '..' forbidden)", p)
	}
	return nil
}

// ValidateJSONAssertions enforces fail-closed bounds, ASCII path allowlist, and Go RE2 compilation.
func ValidateJSONAssertions(assertions []JSONAssertion) error {
	if len(assertions) > MaxJSONAssertions {
		return fmt.Errorf("json_assertions count %d exceeds cap %d", len(assertions), MaxJSONAssertions)
	}
	for i, a := range assertions {
		if err := ValidateJSONAssertionPath(a.Path); err != nil {
			return fmt.Errorf("json_assertions[%d]: %w", i, err)
		}
		switch a.Type {
		case "", "string", "number", "boolean", "array", "object":
		default:
			return fmt.Errorf("json_assertions[%d] (%s): unsupported type %q", i, a.Path, a.Type)
		}
		if a.Equals != nil {
			nodes, totalBytes := 0, 0
			if err := validateJSONAssertionValue(a.Equals, 0, &nodes, &totalBytes); err != nil {
				return fmt.Errorf("json_assertions[%d] (%s): invalid equals value: %w", i, a.Path, err)
			}
		}
		if a.In != nil {
			if len(a.In) == 0 {
				return fmt.Errorf("json_assertions[%d] (%s): in list must not be empty", i, a.Path)
			}
			if len(a.In) > MaxJSONAssertionInItems {
				return fmt.Errorf("json_assertions[%d] (%s): in list length %d exceeds cap %d", i, a.Path, len(a.In), MaxJSONAssertionInItems)
			}
			nodes, totalBytes := 0, 0
			for j, item := range a.In {
				if item == nil {
					return fmt.Errorf("json_assertions[%d] (%s): in[%d] must not be null", i, a.Path, j)
				}
				if err := validateJSONAssertionValue(item, 0, &nodes, &totalBytes); err != nil {
					return fmt.Errorf("json_assertions[%d] (%s): invalid in[%d]: %w", i, a.Path, j, err)
				}
			}
		}
		if len(a.Contains) > MaxJSONAssertionTextBytes {
			return fmt.Errorf("json_assertions[%d] (%s): contains exceeds %d byte cap", i, a.Path, MaxJSONAssertionTextBytes)
		}
		if len(a.NotContains) > MaxJSONAssertionTextBytes {
			return fmt.Errorf("json_assertions[%d] (%s): not_contains exceeds %d byte cap", i, a.Path, MaxJSONAssertionTextBytes)
		}
		if a.Regex != "" {
			if len(a.Regex) > MaxJSONAssertionRegexBytes {
				return fmt.Errorf("json_assertions[%d] (%s): regex length %d exceeds %d byte cap", i, a.Path, len(a.Regex), MaxJSONAssertionRegexBytes)
			}
			if _, err := regexp.Compile(a.Regex); err != nil {
				return fmt.Errorf("json_assertions[%d] (%s): invalid regex: %w", i, a.Path, err)
			}
			if a.CaseInsensitive {
				if _, err := regexp.Compile("(?i)" + a.Regex); err != nil {
					return fmt.Errorf("json_assertions[%d] (%s): invalid case-insensitive regex: %w", i, a.Path, err)
				}
			}
		}
		if a.MinLen != nil && *a.MinLen < 0 {
			return fmt.Errorf("json_assertions[%d] (%s): min_len=%d must be >= 0", i, a.Path, *a.MinLen)
		}
		if a.MaxLen != nil && *a.MaxLen < 0 {
			return fmt.Errorf("json_assertions[%d] (%s): max_len=%d must be >= 0", i, a.Path, *a.MaxLen)
		}
		if a.MinLen != nil && a.MaxLen != nil && *a.MinLen > *a.MaxLen {
			return fmt.Errorf("json_assertions[%d] (%s): min_len=%d exceeds max_len=%d", i, a.Path, *a.MinLen, *a.MaxLen)
		}
	}
	return nil
}

func validateJSONAssertionValue(v any, depth int, nodes, totalBytes *int) error {
	if depth > MaxJSONAssertionValueDepth {
		return fmt.Errorf("value nesting exceeds %d", MaxJSONAssertionValueDepth)
	}
	*nodes++
	if *nodes > MaxJSONAssertionValueNodes {
		return fmt.Errorf("value node count exceeds %d", MaxJSONAssertionValueNodes)
	}
	switch x := v.(type) {
	case nil, bool, int, int64, uint64:
		return nil
	case string:
		if len(x) > MaxJSONAssertionTextBytes {
			return fmt.Errorf("string length %d exceeds %d byte cap", len(x), MaxJSONAssertionTextBytes)
		}
		*totalBytes += len(x)
		if *totalBytes > MaxJSONAssertionValueBytes {
			return fmt.Errorf("aggregate assertion value bytes exceed %d byte cap", MaxJSONAssertionValueBytes)
		}
		return nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return errors.New("non-finite float is forbidden")
		}
		return nil
	case []any:
		for _, elem := range x {
			if err := validateJSONAssertionValue(elem, depth+1, nodes, totalBytes); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		for k, elem := range x {
			if hasControlChars(k) {
				return fmt.Errorf("object key %q contains control characters", k)
			}
			if len(k) > MaxJSONAssertionTextBytes {
				return fmt.Errorf("object key length %d exceeds %d byte cap", len(k), MaxJSONAssertionTextBytes)
			}
			*totalBytes += len(k)
			if *totalBytes > MaxJSONAssertionValueBytes {
				return fmt.Errorf("aggregate assertion value bytes exceed %d byte cap", MaxJSONAssertionValueBytes)
			}
			if err := validateJSONAssertionValue(elem, depth+1, nodes, totalBytes); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported value type %T", v)
	}
}
