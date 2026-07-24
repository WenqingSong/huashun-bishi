package fingerprint

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
)

// Rule defines a single fingerprinting rule loaded from JSON.
type Rule struct {
	Protocol   string            `json:"protocol"`
	Product    string            `json:"product"`
	Pattern    string            `json:"pattern"`
	OSPatterns map[string]string `json:"os_patterns,omitempty"`
	Confidence float64           `json:"confidence"`
	Priority   int               `json:"priority"`

	compiled   *regexp.Regexp
	osCompiled map[string]*regexp.Regexp
}

// Engine holds the compiled rules and performs matching.
type Engine struct {
	rules       []*Rule
	rulesLoaded int
}

// LoadRules reads and compiles rules from a JSON file path.
func LoadRules(path string) (*Engine, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read rules file: %w", err)
	}

	var rawRules []*Rule
	if err := json.Unmarshal(data, &rawRules); err != nil {
		return nil, fmt.Errorf("failed to parse rules JSON: %w", err)
	}

	if len(rawRules) == 0 {
		return nil, fmt.Errorf("rules file contains no rules")
	}

	rules := make([]*Rule, 0, len(rawRules))
	for _, r := range rawRules {
		if r.Confidence < 0 || r.Confidence > 1 {
			return nil, fmt.Errorf("rule %s/%s: confidence %.2f out of [0,1]", r.Protocol, r.Product, r.Confidence)
		}
		compiled, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("rule %s/%s: invalid pattern %q: %w", r.Protocol, r.Product, r.Pattern, err)
		}
		r.compiled = compiled

		if len(r.OSPatterns) > 0 {
			r.osCompiled = make(map[string]*regexp.Regexp)
			for osName, osPattern := range r.OSPatterns {
				osRe, err := regexp.Compile(osPattern)
				if err != nil {
					return nil, fmt.Errorf("rule %s/%s: invalid os_pattern for %q: %w", r.Protocol, r.Product, osName, err)
				}
				r.osCompiled[osName] = osRe
			}
		}
		rules = append(rules, r)
	}

	sort.Slice(rules, func(i, j int) bool {
		return rules[i].Priority > rules[j].Priority
	})

	return &Engine{rules: rules, rulesLoaded: len(rules)}, nil
}

// RulesLoaded returns the number of rules loaded.
func (e *Engine) RulesLoaded() int {
	return e.rulesLoaded
}

// Identify matches a batch of banner inputs against loaded rules.
func (e *Engine) Identify(inputs []BannerInput) []FingerprintResult {
	results := make([]FingerprintResult, len(inputs))
	for i, input := range inputs {
		results[i] = e.identifyOne(input)
	}
	return results
}

func (e *Engine) identifyOne(input BannerInput) FingerprintResult {
	result := FingerprintResult{
		IP: input.IP, Port: input.Port,
		Protocol: "unknown", Product: "", Version: "", OSHint: "", Confidence: 0,
	}

	if input.Banner == "" {
		return result
	}

	for _, rule := range e.rules {
		matches := rule.compiled.FindStringSubmatch(input.Banner)
		if matches == nil {
			continue
		}

		result.Protocol = rule.Protocol
		result.Product = rule.Product
		result.Confidence = rule.Confidence

		for j, name := range rule.compiled.SubexpNames() {
			if name == "version" && j < len(matches) {
				result.Version = matches[j]
			}
		}

		if rule.osCompiled != nil {
			for osName, osRe := range rule.osCompiled {
				if osRe.MatchString(input.Banner) {
					result.OSHint = osName
					break
				}
			}
		}

		return result
	}

	return result
}
