package container

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// buildStage is one FROM of a Dockerfile, as written: its variables are expanded
// only if the final stage needs it.
type buildStage struct{ image, name string }

// BaseImage is the image the final stage of a Dockerfile is built on: a FROM that
// names an earlier stage is followed to that stage's own image, and variables take
// the defaults of the ARGs before the first FROM. It returns "" for scratch.
func BaseImage(dockerfilePath string) (string, error) {
	data, err := os.ReadFile(dockerfilePath)
	if err != nil {
		return "", err
	}

	args := map[string]string{}
	var stages []buildStage
	for _, line := range dockerfileInstructions(string(data)) {
		words := strings.Fields(line)
		switch strings.ToUpper(words[0]) {
		case "ARG":
			if len(stages) > 0 {
				continue // belongs to its stage, and FROM cannot see it
			}
			for _, word := range splitQuoted(strings.TrimSpace(line[len(words[0]):])) {
				name, value, ok := strings.Cut(word, "=")
				if !ok {
					continue
				}
				// A default that cannot be expanded counts as none, reported if it is needed.
				if v, err := expandArgs(unquote(value), args); err == nil {
					args[name] = v
				} else {
					delete(args, name)
				}
			}
		case "FROM":
			words = words[1:]
			for len(words) > 0 && strings.HasPrefix(words[0], "--") {
				words = words[1:]
			}
			if len(words) == 0 {
				return "", errors.New("a FROM instruction names no image")
			}
			s := buildStage{image: unquote(words[0])}
			if len(words) >= 3 && strings.EqualFold(words[1], "AS") {
				s.name = words[2]
			}
			stages = append(stages, s)
		}
	}
	if len(stages) == 0 {
		return "", errors.New("no FROM instruction found")
	}

	// A name refers to the stages before it only: "FROM alpine AS alpine" is the image.
	at := len(stages) - 1
	for {
		image, err := expandArgs(stages[at].image, args)
		if err != nil {
			return "", fmt.Errorf("FROM %s: %w", stages[at].image, err)
		}
		if image == "" {
			return "", fmt.Errorf("FROM %s: the image name is empty", stages[at].image)
		}
		earlier := at - 1
		for earlier >= 0 && !strings.EqualFold(stages[earlier].name, image) {
			earlier--
		}
		if earlier < 0 {
			if strings.EqualFold(image, "scratch") {
				return "", nil
			}
			return image, nil
		}
		at = earlier
	}
}

var (
	escapeDirective = regexp.MustCompile("(?i)^#\\s*escape\\s*=\\s*([\\\\`])\\s*$")
	parserDirective = regexp.MustCompile(`^#\s*[A-Za-z]+\s*=`)
	heredocStart    = regexp.MustCompile(`(?:^|\s)\d*<<(-?)["']?([A-Za-z0-9_.]+)["']?`)
)

// dockerfileInstructions are the instructions of a Dockerfile, one string each:
// continued lines are joined, and comments and heredoc bodies left out (a line of
// SQL in one can start with FROM).
func dockerfileInstructions(text string) []string {
	text = strings.TrimPrefix(text, "\ufeff")
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")

	escape := `\`
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if m := escapeDirective.FindStringSubmatch(line); m != nil {
			escape = m[1]
		}
		if !parserDirective.MatchString(line) {
			break // directives are only read at the top
		}
	}

	var out []string
	var current strings.Builder
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue // also inside a continued instruction
		}
		if rest, continued := strings.CutSuffix(line, escape); continued {
			current.WriteString(rest)
			current.WriteByte(' ')
			continue
		}
		current.WriteString(line)
		instruction := strings.TrimSpace(current.String())
		current.Reset()
		if instruction == "" {
			continue
		}
		out = append(out, instruction)

		switch strings.ToUpper(strings.Fields(instruction)[0]) {
		case "RUN", "COPY", "ADD":
			for _, m := range heredocStart.FindAllStringSubmatch(instruction, -1) {
				i = heredocEnd(lines, i, m[2], m[1] == "-")
			}
		}
	}
	if rest := strings.TrimSpace(current.String()); rest != "" {
		out = append(out, rest)
	}
	return out
}

// heredocEnd is the index of the line that ends the heredoc opened on line start,
// or start when nothing does: then it was not a heredoc.
func heredocEnd(lines []string, start int, word string, trimTabs bool) int {
	for i := start + 1; i < len(lines); i++ {
		line := lines[i]
		if trimTabs {
			line = strings.TrimLeft(line, "\t")
		}
		if line == word {
			return i
		}
	}
	return start
}

// splitQuoted splits s at spaces outside quotes, leaving the quotes in.
func splitQuoted(s string) []string {
	var quote rune
	return strings.FieldsFunc(s, func(r rune) bool {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'':
			quote = r
		case r == ' ' || r == '\t':
			return true
		}
		return false
	})
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

var argReference = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*`)

// expandArgs replaces $NAME, ${NAME}, ${NAME:-default} and ${NAME:+value} (and both
// without the colon). A variable without a value is an error: docker build would take
// it from --build-arg or the platform, which the Dockerfile does not say.
func expandArgs(s string, args map[string]string) (string, error) {
	var out strings.Builder
	for {
		i := strings.IndexByte(s, '$')
		if i < 0 {
			out.WriteString(s)
			return out.String(), nil
		}
		out.WriteString(s[:i])
		s = s[i+1:]

		braced := strings.HasPrefix(s, "{")
		body := s
		if braced {
			end := closingBrace(s)
			if end < 0 {
				return "", errors.New("a ${ is not closed")
			}
			body, s = s[1:end], s[end+1:]
		}
		name := argReference.FindString(body)
		if name == "" {
			return "", errors.New("a $ is not followed by a variable name")
		}
		modifier := body[len(name):]
		if !braced {
			s, modifier = modifier, ""
		}

		value, set := args[name]
		if rest, colon := strings.CutPrefix(modifier, ":"); colon {
			modifier = rest
			set = set && value != ""
			if modifier == "" {
				return "", fmt.Errorf("${%s} is not supported", body)
			}
		}
		switch {
		case modifier == "":
			if !set {
				return "", fmt.Errorf("the variable %s has no default value in the Dockerfile", name)
			}
		case modifier[0] == '-' && set:
			// The default is not needed.
		case modifier[0] == '+' && !set:
			value = ""
		case modifier[0] == '-' || modifier[0] == '+':
			var err error
			if value, err = expandArgs(modifier[1:], args); err != nil {
				return "", err
			}
		default:
			return "", fmt.Errorf("${%s} is not supported", body)
		}
		out.WriteString(value)
	}
}

// closingBrace is the index of the } that closes the { s starts with, or -1.
func closingBrace(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}
