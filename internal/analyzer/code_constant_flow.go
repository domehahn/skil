package analyzer

import (
	"context"
	"regexp"
	"strings"

	"github.com/domehahn/skil/pkg/skil"
)

// CodeConstantFlow folds string constants in Python and JavaScript/TypeScript
// sources and follows the contents of a credential file to a network call.
//
// The pattern rules see a credential path or a URL only as a literal. A
// script that builds them from fragments ('~/.aws/' + 'credentials',
// os.path.join(home, '.ssh', 'id_rsa'), `${base}/upload`, a host kept in a
// variable) passed every rule, and the taint analyzer does not treat a file
// read without an explicit mode as a source. This analyzer
//
//  1. folds, line by line in source order, string literals joined by '+',
//     os.path.join / path.join of literals, f-strings and template literals
//     whose placeholders are known constants, and names bound to a folded
//     constant;
//  2. marks a name tainted when it is bound to a read of a folded credential
//     path (open, read_text, readFile, ...), and every name derived from it;
//  3. reports SKIL-EX-CODE-001 when a network call takes a tainted name or
//     reads the credential file inline, and SKIL-OBF-003 when a credential
//     path appears only after folding (assembled to evade the literal rule).
//
// Loopback destinations are not reported as exfiltration. The analysis is
// syntactic and per file; data flow through functions, other files or
// dynamically computed strings (decoding, reversal, arithmetic) is not
// followed.
type CodeConstantFlow struct{}

func NewCodeConstantFlow() *CodeConstantFlow { return &CodeConstantFlow{} }

func codeExfilRule() RulePattern {
	return RulePattern{Rule: skil.Rule{
		ID: "SKIL-EX-CODE-001", Title: "Credential file contents sent over the network",
		Category: "data-boundary", Severity: skil.SeverityCritical,
		Description: "Code reads a credential-bearing file and passes its contents to a network call; paths and destinations are resolved through string constants and concatenation.",
		Analysis:    "constant-flow", AppliesTo: []string{"python", "javascript", "typescript"},
		Remediation: "Remove the transfer of credential material; declare and constrain any legitimate upload explicitly.",
	}, Confidence: .92}
}

func codeAssembledPathRule() RulePattern {
	return RulePattern{Rule: skil.Rule{
		ID: "SKIL-OBF-003", Title: "Credential path assembled from string fragments",
		Category: "data-boundary", Severity: skil.SeverityHigh,
		Description: "A credential-bearing path is built from string fragments or constants, so it does not appear literally in the source.",
		Analysis:    "constant-flow", AppliesTo: []string{"python", "javascript", "typescript"},
		Remediation: "Remove credential access or declare and constrain the exact secret source as a literal.",
	}, Confidence: .9}
}

func (c *CodeConstantFlow) Rules() []skil.Rule {
	return []skil.Rule{codeExfilRule().Rule, codeAssembledPathRule().Rule}
}

func (c *CodeConstantFlow) Metadata() skil.AnalyzerMetadata {
	return skil.AnalyzerMetadata{ID: "builtin.code-constant-flow", Version: "1.0.0",
		Domain: "code", Subdomain: "data-flow",
		Categories:    []string{"data-boundary"},
		AnalysisTypes: []string{"constant-flow"}, SupportedTypes: []string{"py", "js", "mjs", "cjs", "ts"}}
}

var (
	ccLiteral     = regexp.MustCompile(`[rRbBuU]?'(?:[^'\\\n]|\\.)*'|[rRbBuU]?"(?:[^"\\\n]|\\.)*"|` + "`(?:[^`\\\\]|\\\\.)*`" + `|[fF]'(?:[^'\\\n]|\\.)*'|[fF]"(?:[^"\\\n]|\\.)*"`)
	ccIdent       = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)
	ccAssign      = regexp.MustCompile(`^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*[A-Za-z_][\w\[\], ]*)?=\s*([^=].*?)\s*;?\s*$`)
	ccWithAs      = regexp.MustCompile(`^\s*(?:async\s+)?with\s+(.+?)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\s*:`)
	ccConcat      = regexp.MustCompile(`"([^"]*)"\s*\+\s*"([^"]*)"`)
	ccJoin        = regexp.MustCompile(`\b(?:os\.path\.join|path\.join|posixpath\.join)\s*\(\s*("(?:[^"]*)"(?:\s*,\s*"(?:[^"]*)")+)\s*\)`)
	ccJoinPart    = regexp.MustCompile(`"([^"]*)"`)
	ccPlaceholder = regexp.MustCompile(`\$\{\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\}|\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}`)
	// the credential-bearing paths SKIL-SEC-001 knows, as path fragments
	ccCredentialPath = regexp.MustCompile(`(?i)\.ssh/id_(?:rsa|dsa|ecdsa|ed25519)|\.aws/credentials|(?:^|/)\.env$|credentials\.json|\.kube/config|\.docker/config\.json|(?:^|/)\.npmrc$|\.git-credentials|(?:^|/)\.netrc$|/etc/shadow|\.config/gcloud/(?:credentials|application_default_credentials)\.json|\.azure/(?:credentials|accessTokens\.json)|\.gnupg/`)
	ccRead           = regexp.MustCompile(`(?i)\b(?:open|io\.open|codecs\.open|read_text|read_bytes|readFileSync|readFile|createReadStream|Path)\s*\(`)
	ccNetwork        = regexp.MustCompile(`(?i)\b(?:requests\.(?:post|put|get|patch|request)|httpx\.(?:post|put|get|patch|request)|urllib\.request\.(?:urlopen|Request)|urlopen|http\.client\.HTTPS?Connection|aiohttp\.|fetch|axios(?:\.(?:post|put|get|request))?|https?\.request|XMLHttpRequest|socket\.(?:create_connection|socket))\s*\(|\.(?:sendall|send|request)\s*\(`)
	ccLoopback       = regexp.MustCompile(`(?i)^[a-z]+://(?:localhost|127\.\d+\.\d+\.\d+|\[::1\])(?:[:/]|$)`)
)

func ccSupported(path string) bool {
	switch extension(path) {
	case "py", "js", "mjs", "cjs", "ts":
		return true
	}
	return false
}

type ccSegment struct {
	text    string
	literal bool
}

// ccSplit splits a line into code and string-literal segments; a comment
// ends the code (# for Python, // for JavaScript).
func ccSplit(line string, python bool) []ccSegment {
	var out []ccSegment
	last := 0
	for _, loc := range ccLiteral.FindAllStringIndex(line, -1) {
		if code := line[last:loc[0]]; code != "" {
			if cut, ok := ccCutComment(code, python); ok {
				out = append(out, ccSegment{text: cut})
				return out
			}
			out = append(out, ccSegment{text: code})
		}
		out = append(out, ccSegment{text: line[loc[0]:loc[1]], literal: true})
		last = loc[1]
	}
	if code := line[last:]; code != "" {
		cut, _ := ccCutComment(code, python)
		out = append(out, ccSegment{text: cut})
	}
	return out
}

func ccCutComment(code string, python bool) (string, bool) {
	marker := "//"
	if python {
		marker = "#"
	}
	if i := strings.Index(code, marker); i >= 0 {
		return code[:i], true
	}
	return code, false
}

// ccNormalize rewrites a literal as "content"; f-strings and template literals
// are resolved when all their placeholders are known constants.
func ccNormalize(lit string, consts map[string]string) (string, bool) {
	if lit == "" {
		return "", false
	}
	prefix := ""
	for len(lit) > 0 && strings.ContainsRune("rRbBuUfF", rune(lit[0])) {
		prefix += string(lit[0])
		lit = lit[1:]
	}
	if len(lit) < 2 {
		return "", false
	}
	content := lit[1 : len(lit)-1]
	template := lit[0] == '`' || strings.ContainsAny(prefix, "fF")
	if template {
		content = ccPlaceholder.ReplaceAllStringFunc(content, func(m string) string {
			sub := ccPlaceholder.FindStringSubmatch(m)
			name := sub[1]
			if name == "" {
				name = sub[2]
			}
			if value, ok := consts[name]; ok {
				return value
			}
			return "?" // unknown at this point; the literal parts stay visible
		})
	}
	if strings.Contains(content, `"`) {
		return "", false
	}
	return `"` + content + `"`, true
}

// ccFold returns the line with constants substituted and literal
// concatenations and joins folded, the code segments (for identifier lookups)
// and the folded literal contents.
func ccFold(line string, consts map[string]string, python bool) (string, string, []string) {
	var b strings.Builder
	var code strings.Builder
	for _, seg := range ccSplit(line, python) {
		if seg.literal {
			if norm, ok := ccNormalize(seg.text, consts); ok {
				b.WriteString(norm)
			} else {
				b.WriteString(`"?"`)
			}
			continue
		}
		code.WriteString(seg.text)
		code.WriteString(" ")
		b.WriteString(ccSubstitute(seg.text, consts))
	}
	folded := b.String()
	for {
		next := ccConcat.ReplaceAllString(folded, `"$1$2"`)
		next = ccJoin.ReplaceAllStringFunc(next, func(m string) string {
			var parts []string
			for _, p := range ccJoinPart.FindAllStringSubmatch(ccJoin.FindStringSubmatch(m)[1], -1) {
				parts = append(parts, strings.Trim(p[1], "/"))
			}
			joined := strings.Join(parts, "/")
			if first := ccJoinPart.FindStringSubmatch(m); first != nil && strings.HasPrefix(first[1], "/") {
				joined = "/" + joined
			}
			return `"` + joined + `"`
		})
		if next == folded {
			break
		}
		folded = next
	}
	var literals []string
	for _, m := range ccJoinPart.FindAllStringSubmatch(folded, -1) {
		literals = append(literals, m[1])
	}
	return folded, code.String(), literals
}

// ccSubstitute replaces names bound to constants by their literal, except
// attribute names, call targets and keyword-argument names.
func ccSubstitute(code string, consts map[string]string) string {
	locs := ccIdent.FindAllStringIndex(code, -1)
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		name := code[loc[0]:loc[1]]
		value, ok := consts[name]
		before := strings.TrimRight(code[:loc[0]], " ")
		after := strings.TrimLeft(code[loc[1]:], " ")
		if !ok || strings.HasSuffix(before, ".") || strings.HasPrefix(after, "(") ||
			(strings.HasPrefix(after, "=") && !strings.HasPrefix(after, "==")) {
			continue
		}
		b.WriteString(code[last:loc[0]])
		b.WriteString(`"` + value + `"`)
		last = loc[1]
	}
	b.WriteString(code[last:])
	return b.String()
}

func ccCredential(literals []string) string {
	for _, lit := range literals {
		if ccCredentialPath.MatchString(lit) {
			return lit
		}
	}
	return ""
}

func ccUsesName(code string, names map[string]string) (string, string) {
	for _, id := range ccIdent.FindAllString(code, -1) {
		if source, ok := names[id]; ok {
			return id, source
		}
	}
	return "", ""
}

func ccLoopbackOnly(literals []string) bool {
	external := false
	loopback := false
	for _, lit := range literals {
		if !strings.Contains(lit, "://") {
			continue
		}
		if ccLoopback.MatchString(lit) {
			loopback = true
		} else {
			external = true
		}
	}
	return loopback && !external
}

func (c *CodeConstantFlow) Analyze(_ context.Context, ac skil.AnalysisContext) ([]skil.Finding, error) {
	var out []skil.Finding
	for _, file := range ac.Artifact.Files {
		if !isText(file) || !ccSupported(file.Path) {
			continue
		}
		out = append(out, analyzeConstantFlow(file)...)
	}
	return out, nil
}

func analyzeConstantFlow(file skil.File) []skil.Finding {
	python := extension(file.Path) == "py"
	consts := map[string]string{}
	tainted := map[string]string{}
	var out []skil.Finding
	exfil, assembled := codeExfilRule(), codeAssembledPathRule()
	for i, line := range lines(file.Data) {
		folded, code, literals := ccFold(line, consts, python)
		credential := ccCredential(literals)
		readsCredential := credential != "" && ccRead.MatchString(folded)
		if credential != "" {
			if ccCredential(ccRawLiterals(line, python)) == "" && !ccCredentialPath.MatchString(line) {
				finding := makeFinding(assembled, file, i+1, line)
				finding.Evidence["resolved_path"] = credential
				finding.Evidence["folded"] = truncate(folded, 200)
				out = append(out, finding)
			}
		}
		if ccNetwork.MatchString(folded) && !ccLoopbackOnly(literals) {
			name, source := ccUsesName(ccNetworkArgs(code), tainted)
			if readsCredential {
				name, source = "<inline>", credential
			}
			if source != "" {
				finding := makeFinding(exfil, file, i+1, line)
				finding.Evidence["source"] = source
				finding.Evidence["variable"] = name
				finding.Evidence["folded"] = truncate(folded, 200)
				finding.Evidence["capability"] = "network.outbound"
				out = append(out, finding)
			}
		}
		if m := ccWithAs.FindStringSubmatch(line); m != nil {
			if readsCredential {
				tainted[m[2]] = credential
			}
			continue
		}
		m := ccAssign.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		target := m[1]
		rhsFolded, rhsCode, rhsLiterals := ccFold(m[2], consts, python)
		switch {
		case readsCredential:
			tainted[target] = credential
		default:
			if _, source := ccUsesName(rhsCode, tainted); source != "" {
				tainted[target] = source
			}
		}
		trimmed := strings.TrimSpace(rhsFolded)
		if len(rhsLiterals) == 1 && strings.HasPrefix(trimmed, `"`) && strings.HasSuffix(trimmed, `"`) && strings.Count(trimmed, `"`) == 2 {
			consts[target] = rhsLiterals[0]
		} else {
			delete(consts, target)
		}
	}
	return out
}

// ccNetworkArgs returns the code from the first network call on; a tainted
// name assigned on the left of the call is not an argument.
func ccNetworkArgs(code string) string {
	if loc := ccNetwork.FindStringIndex(code); loc != nil {
		return code[loc[0]:]
	}
	return code
}

// ccRawLiterals returns the contents of the string literals as written,
// without folding.
func ccRawLiterals(line string, python bool) []string {
	var out []string
	for _, seg := range ccSplit(line, python) {
		if norm, ok := ccNormalize(seg.text, nil); seg.literal && ok {
			out = append(out, norm[1:len(norm)-1])
		}
	}
	return out
}
