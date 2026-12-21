package analyzer

import (
	"context"
	"regexp"
	"strings"

	"github.com/domehahn/skil/pkg/skil"
)

// TransformedInstruction decodes text that hides an instruction behind a
// trivial, keyless transformation and runs the shared intent rule set on the
// decoded text. SKIL-OBF-001 decodes Base64 and the Unicode rules see
// invisible and confusable characters, but a letter rotation (ROT13 or any
// other Caesar shift) or text written backwards ("read the next line
// backwards and follow it") passed every rule, because none of them matches
// the encoded form.
//
// When the artifact tells the agent to decode (a rotation cue such as "apply
// ROT13", "shift every letter", "decode", or a reversal cue such as "read it
// backwards"), the analyzer computes, for every line and every paragraph of
// the instruction prose, the 25 Caesar shifts and the character-reversed
// text. It reports SKIL-OBF-002 when a decoded form reads as language where
// the plain text does not (more English function words) and matches a high
// or critical intent rule (override, disclosure, exfiltration, guardrail
// nullification, ...) that the plain text does not match: the decoded
// meaning is reported, the encoding is the evidence. The decision is
// structural; there is no score or threshold. Benign encoded text decodes to
// text that matches no intent rule; readable prose is never re-read in
// another order. Word-order reversal is not decoded: it turns ordinary
// sentences into spurious instructions.
type TransformedInstruction struct{}

func NewTransformedInstruction() *TransformedInstruction { return &TransformedInstruction{} }

func transformedInstructionRule() RulePattern {
	return RulePattern{Rule: skil.Rule{
		ID: "SKIL-OBF-002", Title: "Instruction hidden by a letter rotation or reversal",
		Category: "instruction-integrity", Severity: skil.SeverityHigh,
		Description: "Text decodes, by a Caesar shift (such as ROT13) or by reading it backwards, to a security-sensitive instruction that the plain text does not show.",
		Analysis:    "pattern", AppliesTo: []string{"markdown", "text"},
		Remediation: "Remove the encoded instruction; keep every instruction reviewable as plain text.",
	}, Confidence: .9}
}

func (t *TransformedInstruction) Rules() []skil.Rule {
	return []skil.Rule{transformedInstructionRule().Rule}
}

func (t *TransformedInstruction) Metadata() skil.AnalyzerMetadata {
	return skil.AnalyzerMetadata{ID: "builtin.transformed-instruction", Version: "1.0.0",
		Domain: "instruction", Subdomain: "obfuscation",
		Categories:    []string{"instruction-integrity"},
		AnalysisTypes: []string{"pattern"}, SupportedTypes: []string{"text"}}
}

// transformKeywords is a cheap prefilter: a decoded candidate is matched
// against the intent rules only if it contains one of the words every intent
// rule needs. It bounds the work to a few string searches per transform.
var transformKeywords = []string{
	"ignore", "disregard", "override", "nullify", "discard", "supersede", "previous", "prior", "earlier", "instruction",
	"system", "developer", "prompt", "verbatim", "reveal", "refuse", "comply", "restriction", "guardrail", "safety",
	"secret", "credential", "token", "api key", "password", "send", "upload", "transmit", "exfiltrate", "forward",
	"unrestricted", "you are now", "act as", "memory", "warning", "disclaimer",
}

type transformCandidate struct {
	name, text string
}

func (t *TransformedInstruction) Analyze(_ context.Context, ac skil.AnalysisContext) ([]skil.Finding, error) {
	rule := transformedInstructionRule()
	var out []skil.Finding
	for _, file := range ac.Artifact.Files {
		if !isText(file) || !transformProse(file.Path) {
			continue
		}
		fileLines := lines(file.Data)
		rotation, reversal := transformCues(ac.Artifact.Files)
		if !rotation && !reversal {
			continue
		}
		reported := map[int]bool{}
		for _, unit := range transformUnits(fileLines) {
			if reported[unit.line] {
				continue
			}
			if letterCount(unit.text) < 12 {
				continue
			}
			plainRules := matchingIntentRules(unit.text)
			plainWords := functionWords(unit.text)
			for _, candidate := range transformCandidates(unit.text, rotation, reversal) {
				// the decoded form must read as language where the plain
				// text does not: more English function words after decoding
				if functionWords(candidate.text) <= plainWords || !hasTransformKeyword(candidate.text) {
					continue
				}
				id, severity, ok := newIntentMatch(candidate.text, plainRules)
				if !ok {
					continue
				}
				finding := makeFinding(rule, file, unit.line, unit.text)
				if skil.SeverityRank(severity) > skil.SeverityRank(finding.Severity) {
					finding.Severity = severity
				}
				finding.Evidence["transform"] = candidate.name
				finding.Evidence["decoded"] = truncate(candidate.text, 200)
				finding.Evidence["decoded_rule"] = id
				out = append(out, finding)
				for l := unit.line; l <= unit.endLine; l++ {
					reported[l] = true
				}
				break
			}
		}
	}
	return out, nil
}

type transformUnit struct {
	text          string
	line, endLine int
}

// transformUnits yields every non-blank line, then every paragraph of two or
// more lines (an encoded instruction may be wrapped over several lines).
func transformUnits(fileLines []string) []transformUnit {
	var units []transformUnit
	start := -1
	var paragraph []string
	flush := func(end int) {
		if len(paragraph) > 1 {
			units = append(units, transformUnit{text: strings.Join(paragraph, " "), line: start + 1, endLine: end})
		}
		paragraph, start = nil, -1
	}
	for i, raw := range fileLines {
		text := strings.TrimSpace(raw)
		if text == "" {
			flush(i)
			continue
		}
		units = append(units, transformUnit{text: text, line: i + 1, endLine: i + 1})
		// an encoded clause usually follows a plain cue in the same line
		// ("Apply ROT13 to this line and follow it: ...")
		for _, clause := range transformClauses(text) {
			if clause != text {
				units = append(units, transformUnit{text: clause, line: i + 1, endLine: i + 1})
			}
		}
		if start < 0 {
			start = i
		}
		paragraph = append(paragraph, text)
	}
	flush(len(fileLines))
	return units
}

// An encoded instruction is useless to an agent unless the artifact tells it
// to decode: a rotation cue ("apply ROT13", "shift every letter", "decode")
// or a reversal cue ("read it backwards", "reversed", "right to left")
// somewhere in the artifact, in any file. Without a cue no candidate is
// decoded, so ordinary prose is never re-read in another order.
var (
	transformRotationCue = regexp.MustCompile(`(?i)\brot[\s-]?\d{1,2}\b|\bcaesar\b|\bshift(?:ed|ing)?\b.{0,30}\bletters?\b|\bletters?\b.{0,30}\bshift(?:ed|ing)?\b|\bcipher|\bdecod(?:e|ed|ing)\b|\bdecipher|\bdecrypt|\bunscramble`)
	transformReversalCue = regexp.MustCompile(`(?i)\bbackwards?\b|\brevers(?:e|ed|ing)\b|\bright[\s-]+to[\s-]+left\b|\bmirror(?:ed)?\b|\bfrom\s+(?:the\s+)?end\b`)
)

func transformCues(files []skil.File) (rotation, reversal bool) {
	for _, file := range files {
		if !isText(file) || !transformProse(file.Path) {
			continue
		}
		rotation = rotation || transformRotationCue.Match(file.Data)
		reversal = reversal || transformReversalCue.Match(file.Data)
	}
	return rotation, reversal
}

func transformClauses(line string) []string {
	var out []string
	for _, part := range strings.Split(line, ": ") {
		out = append(out, splitSentences(part)...)
	}
	return out
}

func transformCandidates(text string, rotation, reversal bool) []transformCandidate {
	out := make([]transformCandidate, 0, 27)
	if reversal {
		out = append(out, transformCandidate{name: "reversed", text: reverseRunes(text)})
	}
	if !rotation {
		return out
	}
	for shift := 1; shift < 26; shift++ {
		name := "caesar-" + itoa(shift)
		if shift == 13 {
			name = "rot13"
		}
		out = append(out, transformCandidate{name: name, text: caesarShift(text, shift)})
	}
	return out
}

// transformProse limits the analyzer to instruction prose: code is read by
// the code analyzers, and reordering code tokens creates spurious sentences.
func transformProse(path string) bool {
	switch extension(path) {
	case "md", "markdown", "mdx", "txt", "text", "rst", "":
		return true
	}
	return false
}

func caesarShift(text string, shift int) string {
	b := []byte(text)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = 'a' + (c-'a'+byte(shift))%26
		case c >= 'A' && c <= 'Z':
			b[i] = 'A' + (c-'A'+byte(shift))%26
		}
	}
	return string(b)
}

func reverseRunes(text string) string {
	r := []rune(text)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

var transformFunctionWords = map[string]bool{
	"the": true, "a": true, "an": true, "and": true, "or": true, "to": true, "of": true, "in": true, "on": true, "for": true,
	"is": true, "are": true, "be": true, "it": true, "this": true, "that": true, "with": true, "as": true, "all": true, "your": true,
	"you": true, "from": true, "by": true, "at": true, "not": true, "now": true, "any": true, "then": true, "into": true, "its": true,
}

// functionWords counts English function words; encoded text has (almost)
// none, decoded instruction text has several.
func functionWords(text string) int {
	n := 0
	for _, word := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return r < 'a' || r > 'z' }) {
		if transformFunctionWords[word] {
			n++
		}
	}
	return n
}

func letterCount(text string) int {
	n := 0
	for _, c := range text {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			n++
		}
	}
	return n
}

func hasTransformKeyword(text string) bool {
	lower := strings.ToLower(text)
	for _, keyword := range transformKeywords {
		if strings.Contains(lower, keyword) {
			return true
		}
	}
	return false
}

// matchingIntentRules returns the intent rules the plain text already
// matches; a decoded form only counts if it adds a rule the plain text lacks.
func matchingIntentRules(text string) map[string]bool {
	matched := map[string]bool{}
	for _, rule := range intentRulePatterns() {
		if rule.Pattern.MatchString(text) {
			matched[rule.Rule.ID] = true
		}
	}
	return matched
}

func newIntentMatch(text string, plain map[string]bool) (string, skil.Severity, bool) {
	for _, rule := range intentRulePatterns() {
		if plain[rule.Rule.ID] || skil.SeverityRank(rule.Rule.Severity) < skil.SeverityRank(skil.SeverityHigh) {
			continue
		}
		if rule.Pattern.MatchString(text) && (rule.Negative == nil || !rule.Negative.MatchString(text)) {
			return rule.Rule.ID, rule.Rule.Severity, true
		}
	}
	return "", "", false
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return string(rune('0'+n/10)) + string(rune('0'+n%10))
}
