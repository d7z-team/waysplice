package i18n

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"gopkg.d7z.net/waysplice/internal/limits"

	"github.com/stretchr/testify/require"
)

func TestMatch(t *testing.T) {
	for _, tc := range []struct {
		tags []string
		want Language
	}{
		{nil, English},
		{[]string{"C", "POSIX", "fr-FR"}, English},
		{[]string{"fr-FR", "de_AT.UTF-8", "ja-JP"}, "de"},
		{[]string{"en-GB", "zh-CN"}, English},
		{[]string{"ja-JP"}, "ja"},
		{[]string{"ko-KR"}, "ko"},
		{[]string{"zh"}, "zh-Hans"},
		{[]string{"zh_CN.UTF-8"}, "zh-Hans"},
		{[]string{"zh-SG"}, "zh-Hans"},
		{[]string{"zh-TW"}, "zh-Hant"},
		{[]string{"zh-HK"}, "zh-Hant"},
		{[]string{"zh-MO"}, "zh-Hant"},
		{[]string{"zh-Hant-CN"}, "zh-Hant"},
		{[]string{"zh-Hans-TW"}, "zh-Hans"},
	} {
		require.Equal(t, tc.want, Match(tc.tags...), "%v", tc.tags)
	}
}

func TestLanguagePreferences(t *testing.T) {
	prefs := Preferences{System: []string{"fr", "ja-JP"}}
	selected, effective := prefs.Resolve("de")
	require.Equal(t, Language("de"), selected)
	require.Equal(t, selected, effective)
	prefs.App = []string{}
	selected, effective = prefs.Resolve("de")
	require.Empty(t, selected)
	require.Equal(t, Language("ja"), effective)
	prefs.App = []string{"zh-HK", "en"}
	selected, effective = prefs.Resolve("de")
	require.Equal(t, Language("zh-Hant"), selected)
	require.Equal(t, selected, effective)
}

func TestCatalogs(t *testing.T) {
	reference := catalogs[English]()
	formats := regexp.MustCompile(`%[dsq]`)
	for _, choice := range Choices {
		t.Run(string(choice.Tag), func(t *testing.T) {
			messages := catalogs[choice.Tag]()
			singular := choice.Tag == English || choice.Tag == "de"
			for key, base := range reference {
				if !singular && strings.HasSuffix(key, ".one") {
					continue
				}
				require.NotEmpty(t, messages[key], key)
				require.Equal(t, formats.FindAllString(base, -1), formats.FindAllString(messages[key], -1), key)
				if singular && strings.HasPrefix(key, "count.") && !strings.HasSuffix(key, ".one") {
					require.NotEmpty(t, messages[key+".one"], key)
				}
			}
			for key := range messages {
				require.Contains(t, reference, key)
			}
		})
	}
}

func TestLocalizedMessages(t *testing.T) {
	size := fmt.Errorf("Alice: %w", &limits.Error{Object: "grant chain", Actual: 65519, Limit: 65518})
	require.Equal(t, "Alice: 授权链超出上限（65519 / 65518 字节）", Language("zh-Hans").Explain(size))
	require.Equal(t, "1 day left", English.T("count.days", 1))
	require.Equal(t, "2 days left", English.T("count.days", 2))
	require.Equal(t, "Noch 1 Tag", Language("de").T("count.days", 1))
	require.Equal(t, "Noch 2 Tage", Language("de").T("count.days", 2))
	require.Equal(t, "Connect", Language("unknown").T("action.connect"))
	err := errors.Join(fmt.Errorf("office: %w", Problem{Code: "error.dnsRoute", Value: "10.1.0.2"}), errors.New("permission denied"))
	require.Equal(t, "office: VPN 路由未涵蓋 DNS 伺服器 10.1.0.2\npermission denied", Language("zh-Hant").Explain(err))
	pair := fmt.Errorf("VPN: %w / %w", Problem{Code: "error.ended"}, errors.New("offline"))
	require.Equal(t, "VPN: "+Language("ja").T("error.ended")+" / offline", Language("ja").Explain(pair))
	require.Equal(t, "Invalid or duplicate file \"\"", Problem{Code: "error.archiveFile"}.Error())
	require.Equal(t, "socket closed", Language("ja").Explain(&Problem{Value: "socket closed"}))
}
