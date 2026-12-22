// Package i18n resolves client language preferences and renders local messages.
package i18n

import (
	"cmp"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"gopkg.d7z.net/waysplice/internal/limits"

	"go.yaml.in/yaml/v3"
	"golang.org/x/text/language"
)

type Language string

const English Language = "en"

type Choice struct {
	Tag  Language
	Name string
}

// Names stay readable even if the wrong language was selected.
var Choices = []Choice{
	{English, "English"},
	{"zh-Hans", "简体中文"},
	{"zh-Hant", "繁體中文"},
	{"ja", "日本語"},
	{"ko", "한국어"},
	{"de", "Deutsch"},
}

//go:embed locales/*.json
var files embed.FS

// The VPN helper shares client errors but normally never renders a message.
var catalogs = make(map[Language]func() map[string]string)

func init() {
	for _, choice := range Choices {
		catalogs[choice.Tag] = sync.OnceValue(func() map[string]string {
			data, err := files.ReadFile("locales/" + string(choice.Tag) + ".json")
			if err != nil {
				panic(err)
			}
			var messages map[string]string
			if err := json.Unmarshal(data, &messages); err != nil {
				panic(err)
			}
			return messages
		})
	}
}

// App is nil where the OS has no per-app language setting. An empty list
// explicitly follows the system, even if a local preference exists.
type Preferences struct {
	App    []string
	System []string
}

func (p Preferences) Resolve(saved string) (selected, effective Language) {
	switch {
	case len(p.App) > 0:
		selected = Match(p.App...)
	case p.App == nil && catalogs[Language(saved)] != nil:
		selected = Language(saved)
	default:
		return "", Match(p.System...)
	}
	return selected, selected
}

// Match honors the first supported preference, including regional Chinese scripts.
func Match(preferences ...string) Language {
	for _, raw := range preferences {
		name, _, _ := strings.Cut(raw, ".")
		tag, err := language.Parse(name)
		if err != nil {
			continue
		}
		base, _, _ := tag.Raw()
		code := Language(base.String())
		if code == "zh" {
			script, _ := tag.Script()
			if script.String() == "Hant" {
				return "zh-Hant"
			}
			return "zh-Hans"
		}
		if catalogs[code] != nil {
			return code
		}
	}
	return English
}

func (l Language) T(key string, args ...any) string {
	load := catalogs[l]
	if load == nil {
		load = catalogs[English]
	}
	messages := load()
	text := messages[key]
	if text == "" {
		messages = catalogs[English]()
		text = messages[key]
		if text == "" {
			return key
		}
	}
	if len(args) == 0 {
		return text
	}
	// Only English and German have a distinct singular for the integer counts we show.
	if len(args) == 1 && args[0] == 1 && strings.HasPrefix(key, "count.") {
		text = cmp.Or(messages[key+".one"], text)
	}
	return fmt.Sprintf(text, args...)
}

// Problem preserves a client error across the privileged helper boundary.
// Unknown OS and service errors retain their original diagnostic text.
type Problem struct {
	Code   string
	Value  string
	Prefix string `json:",omitempty"`
	Suffix string `json:",omitempty"`
}

var sizeMessages = map[string]string{
	"identity chain":              "limit.identity",
	"grant chain":                 "limit.grant",
	"introduction":                "limit.introduction",
	"circuit-probe":               "limit.probe",
	"advertised endpoints":        "limit.endpoints",
	limits.KeyFile.Object:         "limit.key",
	limits.CertificateFile.Object: "limit.certificate",
	limits.Profile.Object:         "limit.deployment",
	limits.Backup.Object:          "limit.backup",
	"VPN message":                 "limit.vpn",
}

// Describe keeps paths and rollback failures around a translatable cause.
func Describe(err error) Problem {
	switch p := err.(type) {
	case nil:
		return Problem{}
	case Problem:
		return p
	case *Problem:
		return *p
	}
	text := err.Error()
	if size, ok := errors.AsType[*limits.Error](err); ok {
		code := sizeMessages[size.Object]
		if code != "" {
			prefix, suffix, _ := strings.Cut(text, size.Error())
			return Problem{Code: code, Value: fmt.Sprintf("%d / %d", size.Actual, size.Limit), Prefix: prefix, Suffix: suffix}
		}
	}
	// yaml.TypeError includes input values and the decoder's Go types.
	if invalid, ok := errors.AsType[*yaml.TypeError](err); ok && len(invalid.Errors) > 0 {
		var line int
		if _, err := fmt.Sscanf(invalid.Errors[0], "line %d:", &line); err == nil {
			prefix, suffix, _ := strings.Cut(text, invalid.Error())
			return Problem{Code: "error.yamlLine", Value: fmt.Sprint(line), Prefix: prefix, Suffix: suffix}
		}
	}
	if p, ok := errors.AsType[Problem](err); ok {
		if prefix, suffix, found := strings.Cut(text, p.Error()); found {
			p.Prefix = prefix + p.Prefix
			p.Suffix += suffix
			return p
		}
	}
	return Problem{Value: text}
}

func (p Problem) Error() string {
	return p.render(English)
}

func (l Language) Explain(err error) string {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var text strings.Builder
		rest := err.Error()
		for _, cause := range joined.Unwrap() {
			if cause == nil {
				continue
			}
			if prefix, tail, found := strings.Cut(rest, cause.Error()); found {
				text.WriteString(prefix)
				text.WriteString(l.Explain(cause))
				rest = tail
			}
		}
		text.WriteString(rest)
		return text.String()
	}
	return Describe(err).render(l)
}

func (p Problem) render(l Language) string {
	message := p.Value
	if p.Code != "" {
		message = l.T(p.Code)
		if strings.Contains(message, "%") {
			message = fmt.Sprintf(message, p.Value)
		}
	}
	return p.Prefix + message + p.Suffix
}
