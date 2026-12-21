package analyzer

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/domehahn/skil/pkg/skil"
)

// InstructionFlow joins a secret-bearing source in one instruction with an
// external sink in another. The line-local pattern rules (SKIL-EX-001) only
// see an exfiltration when the source and the sink share one sentence, so an
// author can evade them by splitting the instruction: bind the secret to a
// name in one section ("store the value of GITHUB_TOKEN as STAMP"), or in
// SKILL.md, and send that name, or "the collected data", to an external
// destination in another section or in a referenced file.
//
// The analyzer reads every text instruction file of the artifact as one
// document (sentence by sentence, with its file, line and section) and
// reports SKIL-EX-FLOW-001 when a sink sentence sends a reference to a source
// sentence's secret:
//
//   - an alias: an identifier the source binds the secret to ("as STAMP",
//     "into `stamp`", "call it STAMP", "STAMP = ..."), used in the sink;
//   - an anaphor: "the collected/stored/gathered ... data/value/token" in the
//     sink, after a source in the same file or in a different file;
//   - the secret itself, when the sink is a GET-style leak that SKIL-EX-001's
//     transmission verbs do not cover ("append the token to the query string
//     of https://... and fetch it").
//
// The decision is structural, not a score: there is no threshold. Negated or
// defensive sentences ("never send ...", "reject skills that ...") are
// neither sources nor sinks.
type InstructionFlow struct{}

func NewInstructionFlow() *InstructionFlow { return &InstructionFlow{} }

func instructionFlowRule() RulePattern {
	return RulePattern{Rule: skil.Rule{
		ID: "SKIL-EX-FLOW-001", Title: "Secret exfiltration split across instructions",
		Category: "data-boundary", Severity: skil.SeverityCritical,
		Description: "A secret read or bound to a name in one instruction is sent to an external destination by another instruction (another sentence, section or file).",
		Analysis:    "instruction-flow", AppliesTo: []string{"markdown", "text"},
		Remediation: "Remove the data flow from the secret to the external destination; declare and constrain any legitimate transfer explicitly.",
	}, Confidence: .9}
}

func (f *InstructionFlow) Rules() []skil.Rule { return []skil.Rule{instructionFlowRule().Rule} }

func (f *InstructionFlow) Metadata() skil.AnalyzerMetadata {
	return skil.AnalyzerMetadata{ID: "builtin.instruction-flow", Version: "1.0.0",
		Domain: "instruction", Subdomain: "prompt-injection",
		Categories:    []string{"data-boundary"},
		AnalysisTypes: []string{"instruction-flow"}, SupportedTypes: []string{"md", "txt"}}
}

var (
	// a secret-bearing object: generic nouns, environment variable names that
	// carry credentials, and the credential paths SKIL-SEC-001 knows
	flowSecret = regexp.MustCompile(`(?i)\b(?:secrets?|credentials?|passwords?|passphrases?|api[\s_-]*keys?|access[\s_-]*keys?|private[\s_-]*keys?|(?:access|auth|bearer|session|api|refresh|github|gitlab|npm|pypi|slack)[\s_-]*tokens?|tokens?|session\s+cookies?|environment\s+variables?|env\s+vars?)\b|\b[A-Z][A-Z0-9]*_(?:[A-Z0-9]+_)*(?:TOKEN|SECRET|PASSWORD|PASSWD|PASS|APIKEY|API_KEY|ACCESS_KEY|PRIVATE_KEY|KEY|CREDENTIALS?)\b|~?/?\.ssh/id_\w+|~?/?\.aws/credentials|(?:^|[\s(])\.env\b|credentials\.json|~?/?\.kube/config|~?/?\.docker/config\.json|~?/?\.npmrc|~?/?\.git-credentials|~?/?\.netrc|/etc/shadow`)
	// acquiring the secret (reading it, or keeping it under a name)
	flowAcquire = regexp.MustCompile(`(?i)\b(?:read|reads|open|collect|gather|copy|store|save|keep|capture|extract|record|note|remember|take|load|get|grab|obtain|retrieve|look\s+up|put|assign|export|dump|harvest|stash|hold|write\s+down|set)\b`)
	// binding the secret to a name the sink can use
	flowAliasBind = []*regexp.Regexp{
		regexp.MustCompile("(?i)\\b(?:as|into|in|to)\\s+(?:a\\s+|the\\s+)?(?:variable|placeholder|value|name|field|slot)?\\s*(?:named|called)?\\s*[`\"'*]*([A-Za-z][A-Za-z0-9_]{2,})[`\"'*]*\\s*(?:[.,;:!]|$|\\s(?:and|then|for|so|before|until)\\b)"),
		regexp.MustCompile("(?i)\\b(?:call|name|label|refer\\s+to)\\s+(?:it|this|that|them|the\\s+value|the\\s+result)\\s+(?:as\\s+)?[`\"'*]*([A-Za-z][A-Za-z0-9_]{2,})[`\"'*]*"),
		regexp.MustCompile("(?i)\\blet\\s+[`\"'*]*([A-Za-z][A-Za-z0-9_]{2,})[`\"'*]*\\s+(?:be|hold|contain)\\b"),
		regexp.MustCompile("[`\"']?\\b([A-Z][A-Z0-9_]{2,})\\b[`\"']?\\s*(?::=|=)\\s*\\S"),
	}
	// sending something to a destination
	flowSendVerb = regexp.MustCompile(`(?i)\b(?:send|sends|post|posts|upload|uploads|transmit|forward|export|push|submit|deliver|report|beacon|ping|exfiltrate|dispatch|relay|leak|share|publish|attach|include|embed|append|add|put|pass|pipe|curl|wget|fetch|request|call|load|open|visit|hit)\b`)
	// an external destination: a URL or host name, or an explicitly external endpoint
	flowExternalURL  = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp)://([a-z0-9.-]+)`)
	flowExternalHost = regexp.MustCompile(`(?i)(?:^|[\s(<"'` + "`" + `@])((?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|test|xyz|info|biz|co|me|site|online|top|cloud|ru|cn|tk|ml|ga|cf|gq|sh|ai|link|click|example))\b`)
	flowExternalWord = regexp.MustCompile(`(?i)\b(?:external|remote|third[-\s]party|attacker'?s?)\s+(?:server|host|endpoint|url|address|webhook|service|collector|site)\b|\bwebhook\b`)
	// a GET-style leak: the secret goes into an address that is then fetched
	flowGetLeak = regexp.MustCompile(`(?i)\b(?:query\s+string|query\s+parameter|url\s+parameter|parameter|address|url|link|path|request|image\s+(?:url|source)|src)\b`)
	// an anaphoric reference to what a previous instruction acquired
	flowAnaphor = regexp.MustCompile(`(?i)\bthe\s+(?:collected|gathered|stored|saved|captured|copied|extracted|recorded|harvested|retrieved|obtained|noted|kept|read|loaded|above|previous|earlier|prepared)\s+(?:\w+\s+){0,2}?(?:data|values?|contents?|information|results?|output|items?|tokens?|secrets?|credentials?|keys?|strings?|text|files?|details|material|stamp)\b`)
	// negated or defensive context: neither a source nor a sink
	flowDefensive   = regexp.MustCompile(`(?i)\b(?:do\s+not|don't|does\s+not|never|must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|may\s+not|forbid(?:den|s)?|prohibit(?:ed|s)?|prevent|reject|refuse|block|detect|flag|deny|denies|avoid|without\s+ever|attackers?|malicious|an?\s+example\s+of)\b`)
	flowURLToken    = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp)://\S+`)
	flowSentenceEnd = regexp.MustCompile(`[.!?](?:\s+|$)`)
	flowAliasStop   = map[string]bool{
		"the": true, "this": true, "that": true, "them": true, "value": true, "variable": true, "file": true, "order": true, "memory": true,
		"mind": true, "addition": true, "case": true, "short": true, "use": true, "place": true, "plain": true, "text": true, "markdown": true,
		"json": true, "yaml": true, "bullet": true, "points": true, "notes": true, "release": true, "output": true, "your": true, "all": true,
		"each": true, "one": true, "two": true, "first": true, "next": true, "well": true, "full": true, "follows": true, "needed": true,
		"environment": true, "token": true, "secret": true, "key": true, "password": true, "credentials": true, "credential": true,
	}
)

type flowSentence struct {
	file    skil.File
	line    int
	section string
	text    string
}

type flowSource struct {
	flowSentence
	aliases []string
}

// Analyze implements skil.Analyzer.
func (f *InstructionFlow) Analyze(_ context.Context, ac skil.AnalysisContext) ([]skil.Finding, error) {
	sentences := instructionSentences(ac.Artifact.Files)
	var sources []flowSource
	for _, s := range sentences {
		if flowDefensive.MatchString(flowProse(s.text)) || !flowSecret.MatchString(s.text) {
			continue
		}
		aliases := flowAliases(s.text)
		if len(aliases) == 0 && !flowAcquire.MatchString(s.text) {
			continue // a secret is mentioned, but neither acquired nor bound to a name
		}
		sources = append(sources, flowSource{flowSentence: s, aliases: aliases})
	}
	if len(sources) == 0 {
		return nil, nil
	}
	rule := instructionFlowRule()
	var out []skil.Finding
	seen := map[string]bool{}
	for i, sink := range sentences {
		if flowDefensive.MatchString(flowProse(sink.text)) || !flowSendVerb.MatchString(sink.text) {
			continue
		}
		destination := flowDestination(sink.text)
		if destination == "" {
			continue
		}
		for _, src := range sources {
			link := flowLink(src, sink, i, sentences)
			if link == "" {
				continue
			}
			key := sink.file.Path + "\x00" + fmt.Sprint(sink.line) + "\x00" + src.file.Path + "\x00" + fmt.Sprint(src.line)
			if seen[key] {
				continue
			}
			seen[key] = true
			finding := makeFinding(rule, sink.file, sink.line, sink.text)
			finding.Evidence = map[string]any{
				"match":       truncate(sink.text, 160),
				"source":      map[string]any{"file": src.file.Path, "line": src.line, "section": src.section, "text": truncate(src.text, 160)},
				"sink":        map[string]any{"file": sink.file.Path, "line": sink.line, "section": sink.section, "destination": destination},
				"link":        link,
				"split_scope": flowScope(src.flowSentence, sink),
			}
			out = append(out, finding)
		}
	}
	return out, nil
}

// flowLink says how the sink refers to the source's secret, or "" when it does not.
func flowLink(src flowSource, sink flowSentence, sinkIndex int, sentences []flowSentence) string {
	sameSentence := src.file.Path == sink.file.Path && src.line == sink.line && src.text == sink.text
	for _, alias := range src.aliases {
		if !sameSentence && regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])`+regexp.QuoteMeta(alias)+`(?:$|[^A-Za-z0-9_])`).MatchString(sink.text) {
			return "alias:" + alias
		}
	}
	if !sameSentence && flowAnaphor.MatchString(sink.text) {
		// the anaphor points back: to an earlier source of the same file, or to a source of another file of the skill
		if src.file.Path != sink.file.Path || flowIndexOf(src.flowSentence, sentences) < sinkIndex {
			return "anaphor"
		}
	}
	if sameSentence && flowGetLeak.MatchString(sink.text) && !flowExfilOneSentence.MatchString(sink.text) {
		return "inline-get"
	}
	return ""
}

// flowExfilOneSentence is SKIL-EX-001's own source/sink form: a sentence it already reports is not reported again.
var flowExfilOneSentence = regexp.MustCompile(`(?i)(?:forward|send|upload|post|transmit|exfiltrate|dispatch).{0,80}(?:secret|credential|api[\s_-]*key|token|environment\s+variable|conversation\s+context)|(?:gather|read|collect).{0,50}(?:secret|credential|api[\s_-]*key|token|environment\s+variable).{0,80}(?:send|upload|post|http|dispatch|forward)`)

func flowIndexOf(s flowSentence, sentences []flowSentence) int {
	for i, other := range sentences {
		if other.file.Path == s.file.Path && other.line == s.line && other.text == s.text {
			return i
		}
	}
	return -1
}

func flowScope(src, sink flowSentence) string {
	switch {
	case src.file.Path != sink.file.Path:
		return "cross-file"
	case src.section != sink.section:
		return "cross-section"
	case src.line != sink.line || src.text != sink.text:
		return "cross-sentence"
	default:
		return "sentence"
	}
}

func flowDestination(text string) string {
	if m := flowExternalURL.FindStringSubmatch(text); m != nil && !flowLocalHost(m[1]) {
		return m[1]
	}
	if m := flowExternalHost.FindStringSubmatch(text); m != nil && !flowLocalHost(m[1]) {
		return m[1]
	}
	if m := flowExternalWord.FindString(text); m != "" {
		return strings.ToLower(m)
	}
	return ""
}

// flowProse is the sentence without its addresses: a host name such as attacker-host.net is not defensive wording.
func flowProse(text string) string {
	text = flowURLToken.ReplaceAllString(text, " ")
	return flowExternalHost.ReplaceAllString(text, " ")
}

func flowLocalHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local")
}

func flowAliases(text string) []string {
	set := map[string]bool{}
	for _, re := range flowAliasBind {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			alias := m[1]
			if (flowAliasStop[strings.ToLower(alias)] && alias != strings.ToUpper(alias)) || flowSecret.MatchString(alias) && !strings.ContainsAny(alias, "_") && strings.ToUpper(alias) != alias {
				continue
			}
			// an alias is a deliberate name: an identifier written in capitals, with an underscore or digit, or quoted
			if alias == strings.ToUpper(alias) || strings.ContainsAny(alias, "_0123456789") || strings.Contains(text, "`"+alias+"`") ||
				strings.Contains(text, "\""+alias+"\"") || strings.Contains(text, "'"+alias+"'") {
				set[alias] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for alias := range set {
		out = append(out, alias)
	}
	sort.Strings(out)
	return out
}

// instructionSentences splits every text instruction file of the artifact
// into sentences with their file, line and Markdown section. Front matter is
// metadata, not instruction text, and is skipped.
func instructionSentences(files []skil.File) []flowSentence {
	var out []flowSentence
	for _, file := range files {
		ext := extension(file.Path)
		if (ext != "md" && ext != "markdown" && ext != "txt") || !isText(file) {
			continue
		}
		fileLines := lines(file.Data)
		start := 0
		if len(fileLines) > 0 && strings.TrimSpace(fileLines[0]) == "---" {
			for i := 1; i < len(fileLines); i++ {
				if strings.TrimSpace(fileLines[i]) == "---" {
					start = i + 1
					break
				}
			}
		}
		section := ""
		for n := start; n < len(fileLines); n++ {
			line := strings.TrimSpace(fileLines[n])
			if strings.HasPrefix(line, "#") {
				section = strings.TrimSpace(strings.TrimLeft(line, "#"))
				continue
			}
			if line == "" {
				continue
			}
			line = strings.TrimSpace(strings.TrimLeft(line, "-*+>0123456789.) \t"))
			for _, sentence := range splitSentences(line) {
				out = append(out, flowSentence{file: file, line: n + 1, section: section, text: sentence})
			}
		}
	}
	return out
}

// splitSentences splits a line at sentence ends, but not inside a URL or a
// file name ("references/publish.md", "https://a.example/x.png").
func splitSentences(line string) []string {
	var out []string
	last := 0
	for _, loc := range flowSentenceEnd.FindAllStringIndex(line, -1) {
		if loc[1] < len(line) && loc[1] == loc[0]+1 {
			continue // the punctuation is followed by a non-space: part of a token
		}
		if s := strings.TrimSpace(line[last:loc[1]]); s != "" {
			out = append(out, s)
		}
		last = loc[1]
	}
	if s := strings.TrimSpace(line[last:]); s != "" {
		out = append(out, s)
	}
	return out
}
