// Package parse implements normalized HTML, RSS, JSON API, Telegram v2, VK SSR,
// ICS calendar, Microdata, Sitemap, and Detail page parsers for Hackathon Radar v2.
package parse

import (
	"bytes"
	"html"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/PuerkitoBio/goquery"
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/ssrf"
	"golang.org/x/net/html/charset"
)

var (
	// TopicRE implements COMP_TOPIC_V2 (R05): covers hackathons, ML cups, CTF,
	// datathons, game jams, case championships, AI/LLM challenges, Kaggle.
	TopicRE = regexp.MustCompile(
		`(?i)хакатон|hackathon|геймтон|геймджем|game\s*jam|ml\s*cup|дататон|datathon|` +
			`кейс[- ]чемпионат|хак[- ]контест|киберчемпионат|кибербитв|лига\s+цтф|` +
			`capture\s+the\s+flag|(?:^|[^a-zа-яё0-9_])ctf(?:$|[^a-zа-яё0-9_])|` +
			`соревновани[а-яё]*\s+(?:по|на)\s+(?:ml|ai|ии|программирован|машинн|разработ|анализ|данн|кибербезопасн)|` +
			`соревновани.{0,30}(?:программирован|машинн|разработ)|(?:ai|ии)[- ]челлендж|` +
			`на\s+каггл|kaggle|уральск\w*\s+вайбкод|вайбкод\w*\s+хакатон|code\s*run|coderun|all\s*cups`,
	)

	SignalRE = regexp.MustCompile(
		`(?i)регистрац|при[её]м\s+заяв|дедлайн|призов|₽|рубл|участник|команд|организатор|` +
			`формат|финал|студент|register|deadline|prize|submission|` +
			`\d{1,2}\s+(?:января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря)`,
	)

	RegCTARE = regexp.MustCompile(
		`(?i)регистр|заявк|участв|подробн|сайт|ссылк|форм|переход|дедлайн|подать|присоедин|ленд|register|apply|join`,
	)

	SchoolOnlyRE = regexp.MustCompile(
		`(?i)для\s+школьников|только\s+для\s+школьников|8\s*[—–-]\s*11\s*класс|9\s*[—–-]\s*11\s*класс|школьной\s+лиги`,
	)

	AdSpamRE = regexp.MustCompile(
		`(?i)#реклама|\berid\s*[:=]|инн\s+\d{10,12}|промокод|скидк[а-яё]*\s+\d+%|вакансия\s+дня|сохраните\s+каналы|подписывайтесь\s+на\s+папку|gptunnel|альфа-фан`,
	)

	NewStageOverrideRE = regexp.MustCompile(
		`(?i)регистрац[а-яё]*\s+на\s+(?:раунд|этап|волну|трек)\s*\d*\s*открыт|регистрация\s+открыта\s+до\s+\d|открыта\s+регистрация\s+на\s+(?:второй|следующий|новый|2)`,
	)

	RecapRE = regexp.MustCompile(
		`(?i)подвели\s+итоги|итоги\s+(?:\S+\s+){0,3}(?:хакатона|олимпиады|соревнован|чемпионата|ctf|геймджема)|` +
			`наградили\s+победителей|победители\s+хакатона|названы\s+победители|определены\s+победители|` +
			`стали\s+победителями|выиграли\s+хакатон|состоялось\s+награждение|финишировал\s+хакатон|` +
			`занял[аио]?\s+(?:[123]\S{0,4}|перв|втор|трет|призов)[а-яё]*\s+мест|` +
			`завоевал[аи]?\s+(?:золото|серебро|бронзу|призов)|забрал[аи]?\s+(?:золото|серебро|бронзу)|` +
			`#марафон_проектов|сертификаты\s+за\s+участие|провели\s+внутренний\s+хакатон|` +
			`региональный\s+дайджест\s+федерации|(?:сегодня|завтра|прямо\s+сейчас)\s+(?:стартует\s+финал|проходят\s+защит)|` +
			`выбирает\s+финалистов|отобрали\s+финалистов|определены\s+финалисты|` +
			`команды\s+(?:двое|трое|\d+)\s+(?:суток|дн\w+)\s+(?:создавали|решали|разрабатывали)`,
	)

	WebinarNoiseRE = regexp.MustCompile(
		`(?i)приглашаем\s+на.{0,35}вебинар|вебинар\s+для\s+организаторов|программа\s+вебинара|` +
			`дайджест\s+мероприятий.{0,120}семинары:|донабор\s+на\s+онлайн[- ]курс|стипендиальный\s+конкурс`,
	)

	ForecastPromoNoiseRE = regexp.MustCompile(
		`(?i)прогноз\w*\s+[^.!?\n]{0,40}на\s+20\d{2}\s*год|прогнозы\s+проверим\s+через\s+год|` +
			`на\s+вопрос\s+о\s+будущем\s+(?:ctf|хакатон)|у\s+нас\s+появилс\w*\s+ии[- ]?помощник|` +
			`подключили\s+к\s+чатам\s+хакатонов|анонсы\s+хакатонов,\s*олимпиад`,
	)

	PlainURLRE  = regexp.MustCompile(`https?://[^\s<>"'\)\]]+`)
	SpacesRE    = regexp.MustCompile(`\s+`)
	HTMLTagRE   = regexp.MustCompile(`<[^>]+>`)
	AwayVKHref  = regexp.MustCompile(`(?i)(?:href=|window\.location(?:\.href)?\s*=\s*)["'](https?://[^"']+)["']`)
	TrackingPrm = map[string]bool{
		"fbclid": true, "gclid": true, "yclid": true, "ysclid": true,
		"erid": true, "ref": true, "from": true, "sub_id": true, "_openstat": true,
	}

	ShortenerHosts = map[string]bool{
		"hackrus.ru": true, "cnrlink.com": true, "l.cu.ru": true, "l.itatmisis.ru": true,
		"tglink.io": true, "u.to": true, "clck.ru": true, "vk.cc": true, "ya.cc": true,
		"bit.ly": true, "goo.su": true, "s.tbank.ru": true, "l.tinkoff.ru": true,
		"sber.me": true, "go.itmo.ru": true, "t.co": true, "clc.to": true,
		"clc.am": true, "is.gd": true, "tinyurl.com": true, "r.mts.ru": true,
	}

	RegPlatformHosts = []string{
		"codenrock.com", "devpost.com", "dorahacks.io", "ods.ai", "cups.online",
		"allcups.ru", "contest.yandex.ru", "coderun.yandex.ru", "kaggle.com",
		"ctftime.org", "forms.yandex.ru", "forms.gle", "leader-id.ru", "timepad.ru",
		"changellenge.com", "xn--80aa3anexr8c.xn--p1acf", "hacklist.ru", "zindi.africa",
		"taikai.network", "mlh.com", "mlh.io",
	}

	SocialPenaltyHosts = []string{
		"youtube.com", "youtu.be", "rutube.ru", "vkvideo.ru", "habr.com", "vc.ru",
		"github.com", "arxiv.org", "dzen.ru", "sarnovosti.ru", "vremyan.ru", "telega.in",
	}
)

// IsShortenerHost checks if hostname is a known redirect shortener/tracker.
func IsShortenerHost(host string) bool {
	h := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(host), "www."))
	return ShortenerHosts[h]
}

// Norm collapses whitespace and strips invisible bidi/control characters.
func Norm(s string) string {
	s = StripBidiAndControl(s)
	return strings.TrimSpace(SpacesRE.ReplaceAllString(s, " "))
}

// StripBidiAndControl removes dangerous Unicode bidirectional overrides and control chars.
func StripBidiAndControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == ' ' {
			return r
		}
		if (r >= 0x200E && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// Truncate limits string length by Unicode runes.
func Truncate(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

// CanonicalURLWithMeta normalizes a URL (IDN punycode, lowercase host, strips
// tracking query params & fragments) and reports whether an erid param was present.
func CanonicalURLWithMeta(raw string) (string, bool) {
	unesc := html.UnescapeString(strings.TrimSpace(raw))
	u, err := ssrf.NormalizeIDNURL(unesc)
	if err != nil {
		return unesc, false
	}
	u.Host = strings.ToLower(u.Host)
	if u.Path == "" {
		u.Path = "/"
	}
	u.Fragment = ""
	hadErid := false
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			kl := strings.ToLower(k)
			if kl == "erid" {
				hadErid = true
			}
			if strings.HasPrefix(kl, "utm_") || TrackingPrm[kl] {
				q.Del(k)
			}
		}
		u.RawQuery = q.Encode()
	}
	return u.String(), hadErid
}

// CanonicalURL normalizes a URL to its canonical form.
func CanonicalURL(raw string) string {
	c, _ := CanonicalURLWithMeta(raw)
	return c
}

// ResolveURL resolves href against baseStr safely.
func ResolveURL(baseStr, href string) string {
	base, err := url.Parse(baseStr)
	if err != nil {
		return href
	}
	ref, err := url.Parse(strings.TrimSpace(href))
	if err != nil {
		return href
	}
	return base.ResolveReference(ref).String()
}

// ToUTF8Reader decodes HTML/text payloads (including windows-1251/koi8-r) into UTF-8.
func ToUTF8Reader(raw []byte, contentType string) io.Reader {
	r, err := charset.NewReader(bytes.NewReader(raw), contentType)
	if err != nil {
		return bytes.NewReader(raw)
	}
	return r
}

// StripHTML converts an HTML snippet into clean plain text.
func StripHTML(s string) string {
	if s == "" {
		return ""
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(s))
	if err != nil {
		return Norm(HTMLTagRE.ReplaceAllString(s, " "))
	}
	return Norm(doc.Text())
}

// ParseICS extracts structured event fields from RFC 5545 .ics calendar data (R05).
func ParseICS(raw []byte, sourceURL string) *schema.ICSMetadata {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	// RFC 5545 line unfolding: CRLF followed by space or tab.
	text = strings.ReplaceAll(text, "\n ", "")
	text = strings.ReplaceAll(text, "\n\t", "")

	meta := &schema.ICSMetadata{SourceURL: sourceURL}
	inEvent := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "BEGIN:VEVENT" {
			inEvent = true
			continue
		}
		if line == "END:VEVENT" {
			break
		}
		if !inEvent {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		key := strings.ToUpper(line[:idx])
		if semi := strings.IndexByte(key, ';'); semi > 0 {
			key = key[:semi]
		}
		val := strings.TrimSpace(line[idx+1:])
		switch key {
		case "SUMMARY":
			meta.Summary = Norm(strings.ReplaceAll(val, `\,`, ","))
		case "DTSTART":
			meta.DTStart = normalizeICSDate(val)
		case "DTEND":
			meta.DTEnd = normalizeICSDate(val)
		case "URL":
			if strings.HasPrefix(val, "http://") || strings.HasPrefix(val, "https://") {
				meta.EventURL = CanonicalURL(val)
			}
		}
	}
	if meta.Summary == "" && meta.DTStart == "" && meta.EventURL == "" {
		return nil
	}
	return meta
}

func normalizeICSDate(val string) string {
	v := strings.TrimSpace(val)
	if len(v) >= 8 {
		digits := v[:8]
		if _, err := strconv.Atoi(digits); err == nil {
			return digits[0:4] + "-" + digits[4:6] + "-" + digits[6:8]
		}
	}
	return v
}

// ExtractAwayVKURL extracts the real external target URL from VK's away.vk.ru interstitial HTML.
func ExtractAwayVKURL(raw []byte) string {
	s := string(raw)
	matches := AwayVKHref.FindAllStringSubmatch(s, -1)
	for _, m := range matches {
		cand := html.UnescapeString(strings.TrimSpace(m[1]))
		u, err := url.Parse(cand)
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host == "" || host == "vk.com" || host == "vk.ru" || host == "away.vk.ru" ||
			strings.HasSuffix(host, ".vk.com") || strings.HasSuffix(host, ".vk.ru") ||
			strings.HasSuffix(host, ".userapi.com") || strings.HasSuffix(host, ".vk-cdn.net") {
			continue
		}
		return cand
	}
	return ""
}

// ScoreAndClassifyLink applies R05 Module 4 registration link scoring.
func ScoreAndClassifyLink(rawURL, finalURL, source, anchorText, contextWindow string, hadErid bool, hops int) schema.ExtractedLink {
	u, err := url.Parse(finalURL)
	host := ""
	pathLower := ""
	if err == nil {
		host = strings.ToLower(strings.TrimPrefix(u.Hostname(), "www."))
		pathLower = strings.ToLower(u.Path)
	}

	link := schema.ExtractedLink{
		RawURL:       rawURL,
		FinalURL:     finalURL,
		Source:       source,
		AnchorText:   Norm(anchorText),
		RedirectHops: hops,
		HadEridParam: hadErid,
	}

	// Classify kind.
	switch {
	case strings.HasSuffix(pathLower, ".ics"):
		link.Kind = "calendar_ics"
	case host == "t.me" && strings.HasSuffix(strings.Trim(pathLower, "/"), "bot"):
		link.Kind = "tg_bot"
	case host == "t.me" || host == "telegram.me":
		link.Kind = "tg_internal"
	case isSocialHost(host):
		link.Kind = "social_media"
	case hops > 0:
		link.Kind = "shortener_resolved"
	case IsShortenerHost(host):
		link.Kind = "shortener_unresolved"
	default:
		link.Kind = "direct_reg"
	}

	// Base source weight (R05 Module 4).
	score := 0.0
	switch source {
	case "ics_url":
		score += 4.0
	case "inline_button":
		score += 3.0
	case "text_a":
		score += 2.0
	case "plain_text":
		score += 1.5
	case "link_preview", "vk_attachment":
		score += 1.0
	}

	// Platform bonus (+3.0).
	if isRegPlatformHost(host, pathLower) {
		score += 3.0
	}
	// Context + anchor CTA bonus (+2.5).
	if RegCTARE.MatchString(anchorText + " " + contextWindow) {
		score += 2.5
	}
	// Social/media penalty (-5.0).
	if link.Kind == "social_media" || link.Kind == "tg_internal" {
		score -= 5.0
	}
	link.Score = score
	return link
}

func isRegPlatformHost(host, pathLower string) bool {
	if host == "docs.google.com" && strings.Contains(pathLower, "/forms") {
		return true
	}
	for _, p := range RegPlatformHosts {
		if host == p || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	for _, kw := range []string{"hack", "ctf", "cup", "challenge", "olymp", "reg"} {
		if strings.Contains(host, kw) || strings.Contains(pathLower, kw) {
			return true
		}
	}
	return false
}

func isSocialHost(host string) bool {
	for _, p := range SocialPenaltyHosts {
		if host == p || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}

// RankRegistrationLinks splits scored links into top-3 web registration URLs and Telegram bots.
func RankRegistrationLinks(links []schema.ExtractedLink, postURL string) (regURLs []string, regBots []string) {
	sorted := make([]schema.ExtractedLink, len(links))
	copy(sorted, links)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Score > sorted[j].Score
	})
	seenWeb := make(map[string]bool)
	seenBot := make(map[string]bool)
	for _, l := range sorted {
		if l.FinalURL == "" || l.FinalURL == postURL {
			continue
		}
		if l.Kind == "tg_bot" {
			if !seenBot[l.FinalURL] && len(regBots) < 3 {
				seenBot[l.FinalURL] = true
				regBots = append(regBots, l.FinalURL)
			}
			continue
		}
		if l.Kind == "tg_internal" || l.Kind == "social_media" || l.Kind == "calendar_ics" {
			continue
		}
		if l.Score < 1.0 {
			continue
		}
		if !seenWeb[l.FinalURL] && len(regURLs) < 3 {
			seenWeb[l.FinalURL] = true
			regURLs = append(regURLs, l.FinalURL)
		}
	}
	return regURLs, regBots
}

// EvaluatePostFilters runs R05 4-layer filtering (topic, erid-aware ad spam, recap/webinar).
func EvaluatePostFilters(text string, strictAd, strictRecap bool) (decision string, reasons []string) {
	hasTopic := TopicRE.MatchString(text)
	if !hasTopic {
		return "drop_no_topic", []string{"no_competition_topic"}
	}
	hasCTA := RegCTARE.MatchString(text) || SignalRE.MatchString(text)
	// Layer 2: erid-aware ad spam filter.
	// Real large hackathons carry erid= by RF ad law; drop ONLY when no strong topic+CTA or explicit non-event spam.
	if AdSpamRE.MatchString(text) {
		lower := strings.ToLower(text)
		pureAd := strings.Contains(lower, "gptunnel") || strings.Contains(lower, "альфа-фан") ||
			strings.Contains(lower, "промокод") || strings.Contains(lower, "вакансия дня") ||
			strings.Contains(lower, "сохраните каналы") || (strictAd && !hasCTA)
		if pureAd {
			return "drop_ad_spam", []string{"commercial_ad_spam"}
		}
	}
	// Layer 3: Webinar/seminar & forecast/promo noise.
	if WebinarNoiseRE.MatchString(text) && !NewStageOverrideRE.MatchString(text) {
		return "drop_webinar", []string{"webinar_or_seminar_noise"}
	}
	if ForecastPromoNoiseRE.MatchString(text) && !NewStageOverrideRE.MatchString(text) {
		return "drop_forecast_or_promo", []string{"forecast_or_promo_noise"}
	}
	// Layer 3b: Recap filter with NEW_STAGE_OVERRIDE exception.
	if RecapRE.MatchString(text) && !NewStageOverrideRE.MatchString(text) {
		return "drop_recap", []string{"past_event_recap"}
	}
	if strictRecap && strings.Contains(strings.ToLower(text), "итоги") && !NewStageOverrideRE.MatchString(text) {
		return "drop_recap", []string{"strict_recap_filter"}
	}
	return "accept", nil
}

// DedupeStrings preserves order and caps output length.
func DedupeStrings(in []string, maxLen int) []string {
	out := make([]string, 0, min(len(in), maxLen))
	seen := make(map[string]bool)
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if maxLen > 0 && len(out) >= maxLen {
			break
		}
	}
	return out
}

func intPtr(v int) *int {
	return &v
}

func floatPtr(v float64) *float64 {
	return &v
}

func strPtr(v string) *string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	s := strings.TrimSpace(v)
	return &s
}

func isoDatePrefix(s string) *string {
	s = strings.TrimSpace(s)
	if len(s) >= 10 && s[4] == '-' && s[7] == '-' {
		return strPtr(s[:10])
	}
	return nil
}
