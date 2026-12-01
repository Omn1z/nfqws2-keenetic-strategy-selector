package config

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// NormalizeWANInterfaces makes literal WAN lists compatible with upstream
// shell loops. Only assignment-only configuration files are edited: arbitrary
// shell programs and dynamic ISP_INTERFACE values are preserved verbatim.
func NormalizeWANInterfaces(source string) (string, error) {
	assignments, safe, err := shellConfigAssignments(source)
	if err != nil {
		return source, err
	}
	if !safe {
		return source, nil
	}
	var out strings.Builder
	start := 0
	for _, assignment := range assignments {
		if assignment.key != "ISP_INTERFACE" {
			continue
		}
		if !assignment.literal {
			continue
		}
		ifaces, err := splitWANInterfaces(assignment.value)
		if err != nil {
			return source, err
		}
		value := strings.Join(ifaces, " ")
		if value == assignment.value {
			continue
		}
		encoded := value
		if assignment.quote != 0 {
			encoded = string(assignment.quote) + value + string(assignment.quote)
		} else if strings.Contains(value, " ") {
			encoded = `"` + value + `"`
		}
		out.WriteString(source[start:assignment.from])
		out.WriteString(encoded)
		start = assignment.to
	}
	if start == 0 {
		return source, nil
	}
	out.WriteString(source[start:])
	return out.String(), nil
}

// WANInterfacesFromConf reads the last standalone ISP_INTERFACE assignment
// without evaluating shell. Missing/dynamic values and shell programs return
// nil, allowing callers to retain their existing defaults.
func WANInterfacesFromConf(source string) ([]string, error) {
	assignments, safe, err := shellConfigAssignments(source)
	if err != nil {
		return nil, err
	}
	if !safe {
		return nil, nil
	}
	var ifaces []string
	for _, assignment := range assignments {
		if assignment.key != "ISP_INTERFACE" {
			continue
		}
		ifaces = nil
		if !assignment.literal {
			continue
		}
		var err error
		ifaces, err = splitWANInterfaces(assignment.value)
		if err != nil {
			return nil, err
		}
	}
	return ifaces, nil
}

type wanAssignment struct {
	key      string
	from, to int
	value    string
	quote    byte
	literal  bool
}

// ShellConfigValues returns quoted assignment words without evaluating shell.
// This also permits simple $VARIABLE references used by the vendor MODE_* keys.
func ShellConfigValues(source string) (map[string]string, error) {
	assignments, safe, err := shellConfigAssignments(source)
	if err != nil {
		return nil, err
	}
	if !safe {
		return nil, fmt.Errorf("конфиг содержит shell-команды или сложные выражения")
	}
	out := make(map[string]string, len(assignments))
	for _, a := range assignments {
		out[a.key] = source[a.from:a.to]
	}
	return out, nil
}

// PatchShellConfigValues preserves comments, unrelated settings and the final
// managed service block. Inputs must be assignment-only shell configurations.
func PatchShellConfigValues(source string, values map[string]string) (string, error) {
	assignments, safe, err := shellConfigAssignments(source)
	if err != nil {
		return "", err
	}
	if !safe {
		return "", fmt.Errorf("конфиг содержит shell-команды или сложные выражения")
	}
	for key, value := range values {
		parsed, err := ShellConfigValues(key + "=" + value + "\n")
		if err != nil || len(parsed) != 1 || parsed[key] != value {
			return "", fmt.Errorf("некорректное значение %s", key)
		}
	}
	seen := map[string]bool{}
	var out strings.Builder
	start := 0
	for _, a := range assignments {
		if value, ok := values[a.key]; ok {
			out.WriteString(source[start:a.from])
			out.WriteString(value)
			start = a.to
			seen[a.key] = true
		}
	}
	out.WriteString(source[start:])
	result := out.String()
	// Append missing base assignments before the final service overrides.
	from, _, managed, err := ManagedServiceConfigRange(result)
	if err != nil {
		return "", err
	}
	if !managed {
		from = len(result)
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		if !seen[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var extra strings.Builder
	for _, key := range keys {
		extra.WriteString(key + "=" + values[key] + "\n")
	}
	if extra.Len() == 0 {
		return result, nil
	}
	return strings.TrimRight(result[:from], "\n") + "\n" + extra.String() + result[from:], nil
}

// OrderShellConfigKeys keeps MODE_ALL -> MODE_LIST -> MODE_AUTO expansion
// correct when an older vendor config declared these variables in another order.
func OrderShellConfigKeys(source string, keys []string) (string, error) {
	assignments, safe, err := shellConfigAssignments(source)
	if err != nil {
		return "", err
	}
	if !safe {
		return "", fmt.Errorf("конфиг содержит shell-команды или сложные выражения")
	}
	selected := map[string]bool{}
	for _, key := range keys {
		selected[key] = true
	}
	values := map[string]string{}
	var out strings.Builder
	start, insertion := 0, -1
	for _, a := range assignments {
		if !selected[a.key] {
			continue
		}
		from := strings.LastIndex(source[:a.from], "\n") + 1
		to, _ := wanStatementEnd(source, from)
		if to < len(source) {
			to++
		}
		out.WriteString(source[start:from])
		if insertion < 0 {
			insertion = out.Len()
		}
		values[a.key] = source[a.from:a.to]
		start = to
	}
	if insertion < 0 {
		return source, nil
	}
	out.WriteString(source[start:])
	result := out.String()
	var block strings.Builder
	for _, key := range keys {
		if value, ok := values[key]; ok {
			block.WriteString(key + "=" + value + "\n")
		}
	}
	return result[:insertion] + block.String() + result[insertion:], nil
}

func splitWANInterfaces(value string) ([]string, error) {
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	ifaces := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, iface := range parts {
		if len(iface) > 15 {
			return nil, fmt.Errorf("ISP_INTERFACE: имя интерфейса %q длиннее 15 байт; разделяйте интерфейсы пробелом или запятой", iface)
		}
		name := strings.TrimSuffix(iface, "+") // iptables permits a terminal prefix wildcard.
		if name == "." || name == ".." {
			return nil, fmt.Errorf("ISP_INTERFACE: недопустимое имя интерфейса %q", iface)
		}
		for _, ch := range name {
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
				(ch >= '0' && ch <= '9') || strings.ContainsRune("_.:-", ch)) {
				return nil, fmt.Errorf("ISP_INTERFACE: недопустимое имя интерфейса %q", iface)
			}
		}
		if !seen[iface] {
			seen[iface] = true
			ifaces = append(ifaces, iface)
		}
	}
	return ifaces, nil
}

// A conservative statement scanner deliberately refuses command substitutions,
// compound shell statements and heredocs. It understands quoting/continuations
// so an assignment-looking line inside a multiline strategy is never edited.
func shellConfigAssignments(source string) ([]wanAssignment, bool, error) {
	from, to, managed, err := ManagedServiceConfigRange(source)
	if err != nil {
		return nil, false, err
	}
	var assignments []wanAssignment
	for start := 0; start < len(source); {
		if managed && start == from {
			start = to
			continue
		}
		end, safe := wanStatementEnd(source, start)
		if !safe {
			return nil, false, nil
		}
		pos := start
		for pos < end && wanHorizontalSpace(source[pos]) {
			pos++
		}
		if pos == end || source[pos] == '#' {
			start = end + 1
			continue
		}
		if strings.HasPrefix(source[pos:end], "export") && pos+6 < end && wanHorizontalSpace(source[pos+6]) {
			pos += 6
			for pos < end && wanHorizontalSpace(source[pos]) {
				pos++
			}
		}
		keyStart := pos
		for pos < end && wanNameChar(source[pos], pos == keyStart) {
			pos++
		}
		if pos == keyStart || pos == end || source[pos] != '=' {
			return nil, false, nil
		}
		key := source[keyStart:pos]
		pos++
		assignment, safe := wanAssignmentValue(source, pos, end)
		if !safe {
			return nil, false, nil
		}
		assignment.key = key
		assignments = append(assignments, assignment)
		start = end + 1
	}
	return assignments, true, nil
}

// LiteralShellConfigValue reads the last base assignment without evaluating
// shell. Managed service overrides are excluded so edits retain global values.
func LiteralShellConfigValue(source, key string) (value string, present bool, err error) {
	assignments, safe, err := shellConfigAssignments(source)
	if err != nil {
		return "", false, err
	}
	if !safe {
		return "", false, fmt.Errorf("%s: конфиг содержит shell-команды или сложные выражения", key)
	}
	var selected *wanAssignment
	for i := range assignments {
		if assignments[i].key == key {
			selected = &assignments[i]
		}
	}
	if selected == nil {
		return "", false, nil
	}
	if !selected.literal {
		return "", true, fmt.Errorf("%s: для автоматического объединения портов укажите буквальное значение", key)
	}
	return selected.value, true, nil
}

const serviceConfigBegin = "# BEGIN N2S SERVICE STRATEGIES"
const serviceConfigEnd = "# END N2S SERVICE STRATEGIES"

var servicePortAssignment = regexp.MustCompile(`^(TCP_PORTS|UDP_PORTS)=(?:'[0-9,:]*'|"[0-9,:]*"|[0-9,:]*)$`)

// ManagedServiceConfigRange finds one final, generated service block. Markers
// inside quoted multiline values are data, never block delimiters. Only the
// narrowly generated assignments are hidden from base config editing.
func ManagedServiceConfigRange(source string) (from, to int, present bool, err error) {
	inside := false
	seen := map[string]bool{}
	invalid := func() (int, int, bool, error) {
		return 0, 0, false, fmt.Errorf("некорректный управляемый блок сервисных стратегий: используйте полный редактор конфига")
	}
	for start := 0; start < len(source); {
		end := serviceStatementEnd(source, start)
		statement := strings.TrimSuffix(source[start:end], "\r")
		trimmed := strings.TrimSpace(statement)
		switch trimmed {
		case serviceConfigBegin:
			if statement != serviceConfigBegin || inside || present {
				return invalid()
			}
			from, inside = start, true
		case serviceConfigEnd:
			if statement != serviceConfigEnd || !inside || !seen["NFQWS_ARGS_CUSTOM"] {
				return invalid()
			}
			to, present, inside = end, true, false
			if to < len(source) && source[to] == '\n' {
				to++
			}
		default:
			if inside && trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				key := ""
				if match := servicePortAssignment.FindStringSubmatch(statement); match != nil {
					key = match[1]
				} else if strings.HasPrefix(statement, `NFQWS_ARGS_CUSTOM="`) && strings.HasSuffix(statement, `${NFQWS_ARGS_CUSTOM:+ --new }${NFQWS_ARGS_CUSTOM}"`) {
					literal := strings.TrimSuffix(strings.TrimPrefix(statement, `NFQWS_ARGS_CUSTOM="`), `${NFQWS_ARGS_CUSTOM:+ --new }${NFQWS_ARGS_CUSTOM}"`)
					if validServiceConfigLiteral(literal) {
						key = "NFQWS_ARGS_CUSTOM"
					}
				}
				if key == "" || seen[key] {
					return invalid()
				}
				seen[key] = true
			} else if present && trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				return invalid() // The generated overrides must remain final.
			}
		}
		start = end + 1
	}
	if inside {
		return invalid()
	}
	return from, to, present, nil
}

// The generator escapes these four characters inside its double-quoted
// assignment. Accept that encoding without permitting shell expansion, closing
// the quote, or preserving an unknown backslash escape unexpectedly.
func validServiceConfigLiteral(literal string) bool {
	for i := 0; i < len(literal); i++ {
		switch literal[i] {
		case '\\':
			i++
			if i == len(literal) || !strings.ContainsRune("\\\"$`", rune(literal[i])) {
				return false
			}
		case '$', '`', '"', '\r', '\n':
			return false
		}
	}
	return true
}

func serviceStatementEnd(source string, from int) int {
	var quote byte
	for i := from; i < len(source); i++ {
		ch := source[i]
		if ch == '\\' && quote != '\'' {
			i++
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' || ch == '`' {
			quote = ch
		} else if ch == '#' && (i == from || wanHorizontalSpace(source[i-1])) {
			if next := strings.IndexByte(source[i:], '\n'); next >= 0 {
				return i + next
			}
			return len(source)
		} else if ch == '\n' {
			return i
		}
	}
	return len(source)
}

func wanHorizontalSpace(ch byte) bool { return ch == ' ' || ch == '\t' || ch == '\r' }

func wanNameChar(ch byte, first bool) bool {
	return ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch == '_' || !first && ch >= '0' && ch <= '9'
}

func wanStatementEnd(source string, start int) (int, bool) {
	var quote byte
	for pos := start; pos < len(source); pos++ {
		ch := source[pos]
		if ch == '\\' && quote != '\'' {
			if pos+1 == len(source) {
				return len(source), false
			}
			pos++
			continue
		}
		if quote == '\'' {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '`' || ch == '$' && pos+1 < len(source) && (source[pos+1] == '(' || source[pos+1] == '\'') {
			return len(source), false
		}
		if ch == '$' && pos+1 < len(source) && source[pos+1] == '{' {
			// Simple braced variables cannot contain shell syntax or newlines.
			last := pos + 2
			for last < len(source) && wanNameChar(source[last], last == pos+2) {
				last++
			}
			if last == pos+2 || last == len(source) || source[last] != '}' {
				return len(source), false
			}
			pos = last
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case '#':
			if pos == start || wanHorizontalSpace(source[pos-1]) {
				if offset := strings.IndexByte(source[pos:], '\n'); offset >= 0 {
					return pos + offset, true
				}
				return len(source), true
			}
		case '\n':
			return pos, true
		}
	}
	return len(source), quote == 0
}

func wanAssignmentValue(source string, from, end int) (wanAssignment, bool) {
	assignment := wanAssignment{from: from, literal: true}
	var value strings.Builder
	var quote byte
	pos := from
	for ; pos < end; pos++ {
		ch := source[pos]
		if quote == 0 && (wanHorizontalSpace(ch) || strings.ContainsRune(";|&<>()", rune(ch))) {
			break
		}
		if ch == '\\' && quote != '\'' {
			if pos+1 == end {
				return assignment, false
			}
			next := source[pos+1]
			if quote == '"' && !strings.ContainsRune("$`\"\\\n", rune(next)) {
				value.WriteByte(ch) // Inside double quotes, \x stays \x.
				continue
			}
			pos++
			if next != '\n' {
				value.WriteByte(next)
			}
			continue
		}
		if quote == 0 && (ch == '\'' || ch == '"') {
			quote = ch
			continue
		}
		if quote != 0 && ch == quote {
			quote = 0
			continue
		}
		if quote != '\'' && ch == '$' {
			assignment.literal = false
		}
		if quote == 0 && ch == '~' && (pos == from || source[pos-1] == ':') {
			assignment.literal = false // Shell assignment words can expand home directories.
		}
		value.WriteByte(ch)
	}
	assignment.to = pos
	assignment.value = value.String()
	if pos-from >= 2 && (source[from] == '\'' || source[from] == '"') && source[pos-1] == source[from] {
		assignment.quote = source[from]
	}
	for pos < end && wanHorizontalSpace(source[pos]) {
		pos++
	}
	return assignment, quote == 0 && (pos == end || source[pos] == '#')
}
