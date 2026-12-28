package parse

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
)

var (
	dataPostRE   = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_]{3,31})/([1-9][0-9]{0,12})$`)
	viewsNumRE   = regexp.MustCompile(`^(\d+(?:[.,]\d+)?)([KkMm])?$`)
	digestHeadRE = regexp.MustCompile(`(?i)дедлайн\w*\s+ближайш|дайджест\s+(?:ноябр|декабр|январ|феврал|март|апрел|май|июн|июл|август|сентябр|октябр|недел|хакатон)|кейс[- ]чемпионат\w*\s+и\s+хакатон|подборка\s+хакатон|ближайшие\s+хакатон`)
	digestLineRE = regexp.MustCompile(`^(?:[🔸🔹▫️▪️•▶️🔥⚡📌🏆🚀\-–—*]+\s*)(.+)$`)
	bulletMetaRE = regexp.MustCompile(`(?i)^[•▪▫▸►🔸🔹\-–—*]+\s*(?:описание|когда|локация|призы|регистрация|особенности|ссылка|где|формат|дедлайн|анонсы)(?:\s*:|\s|$)`)
	digestDateRE = regexp.MustCompile(`(?i)(?:до|дедлайн)\s+(\d{1,2})\.(\d{2})(?:\.(20\d{2}))?`)
)

// TelegramOptions configures per-channel parser flags from sources.json (R05 §5.2).
type TelegramOptions struct {
	DigestExplode bool
	StrictAd      bool
	StrictRecap   bool
	AllowBotReg   bool
	TagSchoolOnly bool
}

// ParseTelegramV2 parses https://t.me/s/<channel> implementing all R05 Modules 1-6.
// It returns normalized entries along with discovered ICS URLs (via Entry.ICSMetadata.SourceURL)
// and shortener outbound links ready for optional SSRF-safe unwrapping by fetch/pool.
func ParseTelegramV2(raw []byte, contentType string, opts TelegramOptions) ([]schema.Entry, int, error) {
	doc, err := goquery.NewDocumentFromReader(ToUTF8Reader(raw, contentType))
	if err != nil {
		return nil, 0, err
	}
	msgs := doc.Find(".tgme_widget_message[data-post]")
	if msgs.Length() == 0 {
		return nil, 0, errors.New("telegram layout / no messages")
	}

	out := make([]schema.Entry, 0, msgs.Length())
	msgs.Each(func(_ int, s *goquery.Selection) {
		if s.HasClass("service_message") {
			return
		}
		rawPost, _ := s.Attr("data-post")
		postMatch := dataPostRE.FindStringSubmatch(strings.TrimSpace(rawPost))
		if len(postMatch) != 3 {
			return
		}
		canonicalChan := postMatch[1]
		msgID := postMatch[2]
		postURL := fmt.Sprintf("https://t.me/%s/%s", canonicalChan, msgID)

		// Skip empty grouped photo album shells (saves ~15.7% wasted work, R05 §6.3).
		body := s.Find(".tgme_widget_message_text").First()
		preview := s.Find("a.tgme_widget_message_link_preview").First()
		if body.Length() == 0 && preview.Length() == 0 {
			return
		}

		// Clean dangerous subtrees and convert <br> to newlines before extracting text.
		var rawLines []string
		fullText := ""
		if body.Length() > 0 {
			clone := body.Clone()
			clone.Find("script,style,noscript,template,iframe,svg").Remove()
			clone.Find("br").ReplaceWithHtml("\n")
			rawText := StripBidiAndControl(clone.Text())
			for _, ln := range strings.Split(rawText, "\n") {
				if t := Norm(ln); t != "" {
					rawLines = append(rawLines, t)
				}
			}
			fullText = Norm(strings.Join(rawLines, " "))
		}

		previewTitle := Norm(s.Find(".link_preview_title").First().Text())
		previewDesc := Norm(s.Find(".link_preview_description").First().Text())
		combinedText := Norm(strings.Join([]string{fullText, previewTitle, previewDesc}, " "))
		if combinedText == "" {
			return
		}

		// Evaluate R05 4-layer filters.
		decision, _ := EvaluatePostFilters(combinedText, opts.StrictAd, opts.StrictRecap)
		if decision != "accept" {
			return
		}

		// Published date.
		var pub *string
		if dtAttr, ok := s.Find("time[datetime]").First().Attr("datetime"); ok && len(dtAttr) >= 10 {
			d := dtAttr[:10]
			pub = &d
		}

		// Views with exact/rounded_display/missing precision (never 0 when missing).
		viewsRaw := Norm(s.Find(".tgme_widget_message_views").First().Text())
		viewsVal, viewsPrec := parseViewsPrecision(viewsRaw)

		// Forward provenance (R05 Layer 4: never drop forwards blindly).
		var fwd *schema.ForwardProvenance
		fwdEl := s.Find(".tgme_widget_message_forwarded_from_name").First()
		if fwdEl.Length() > 0 {
			originName := Norm(fwdEl.Text())
			originURL, _ := fwdEl.Attr("href")
			originChan := ""
			if u, err := url.Parse(originURL); err == nil && strings.EqualFold(u.Hostname(), "t.me") {
				parts := strings.Split(strings.Trim(u.Path, "/"), "/")
				if len(parts) > 0 {
					originChan = parts[0]
				}
			}
			fwd = &schema.ForwardProvenance{
				IsForwarded: true,
				OriginName:  originName,
				OriginURL:   CanonicalURL(originURL),
				OriginChan:  originChan,
			}
		}

		// Multi-source link extraction (R05 Module 2): 4 independent sources.
		var extracted []schema.ExtractedLink
		var icsURL string
		seenRaw := make(map[string]bool)
		addLink := func(href, source, anchor, ctxWin string) {
			href = strings.TrimSpace(href)
			if href == "" || strings.HasPrefix(href, "#") || strings.HasPrefix(href, "?q=") {
				return
			}
			if !strings.HasPrefix(href, "http://") && !strings.HasPrefix(href, "https://") {
				return
			}
			cu, hadErid := CanonicalURLWithMeta(href)
			u, err := url.Parse(cu)
			if err != nil {
				return
			}
			host := strings.ToLower(u.Hostname())
			// R05 Mandatory filter: drop *.controller.bot media-preview traps.
			if host == "controller.bot" || strings.HasSuffix(host, ".controller.bot") {
				return
			}
			if seenRaw[cu+"|"+source] {
				return
			}
			seenRaw[cu+"|"+source] = true
			if strings.HasSuffix(strings.ToLower(u.Path), ".ics") && icsURL == "" {
				icsURL = cu
			}
			extracted = append(extracted, ScoreAndClassifyLink(href, cu, source, anchor, ctxWin, hadErid, 0))
		}

		// 1) text_a links
		if body.Length() > 0 {
			body.Find("a[href]").Each(func(_ int, a *goquery.Selection) {
				anchor := Norm(a.Text())
				// Skip pure hashtags or non-bot @mentions.
				if strings.HasPrefix(anchor, "#") {
					return
				}
				if strings.HasPrefix(anchor, "@") && !strings.HasSuffix(strings.ToLower(anchor), "bot") {
					return
				}
				if href, ok := a.Attr("href"); ok {
					addLink(href, "text_a", anchor, contextAround(fullText, anchor))
				}
			})
		}

		// 2) inline buttons (.tgme_widget_message_inline_button & keyboard)
		s.Find(".tgme_widget_message_inline_button[href], .tgme_widget_message_inline_keyboard a[href]").Each(func(_ int, btn *goquery.Selection) {
			if href, ok := btn.Attr("href"); ok {
				anchor := Norm(btn.Text())
				addLink(href, "inline_button", anchor, fullText)
			}
		})

		// 3) link preview card
		if preview.Length() > 0 {
			if href, ok := preview.Attr("href"); ok {
				addLink(href, "link_preview", previewTitle, previewDesc)
			}
		}

		// 4) plain URLs in text
		for _, m := range PlainURLRE.FindAllString(fullText, -1) {
			clean := strings.TrimRight(m, ".,;:!?")
			addLink(clean, "plain_text", "", contextAround(fullText, clean))
		}

		regURLs, regBots := RankRegistrationLinks(extracted, postURL)
		var outbound []string
		for _, l := range extracted {
			if l.Kind != "tg_internal" && l.Kind != "social_media" {
				outbound = append(outbound, l.FinalURL)
			}
		}

		// Audience tag (R05 Layer 4).
		audience := "student_adult"
		if opts.TagSchoolOnly || SchoolOnlyRE.MatchString(combinedText) {
			audience = "school_only"
		}

		// Digest Explosion (R05 Module 6) for multi-event digests.
		if opts.DigestExplode && body.Length() > 0 {
			if children := tryExplodeDigest(body, rawLines, combinedText, postURL, canonicalChan, pub, viewsVal, viewsRaw, viewsPrec); len(children) > 0 {
				out = append(out, children...)
				return
			}
		}

		// Choose best first meaningful title line (never pick bullet metadata like "• Описание: ...").
		title := ""
		for _, ln := range rawLines {
			if bulletMetaRE.MatchString(ln) {
				continue
			}
			if TopicRE.MatchString(ln) {
				title = ln
				break
			}
		}
		if title == "" {
			for _, ln := range rawLines {
				if !bulletMetaRE.MatchString(ln) {
					title = ln
					break
				}
			}
		}
		if title == "" && len(rawLines) > 0 {
			title = rawLines[0]
		}
		if title == "" {
			title = combinedText
		}

		var icsMeta *schema.ICSMetadata
		if icsURL != "" {
			icsMeta = &schema.ICSMetadata{SourceURL: icsURL}
		}

		out = append(out, schema.Entry{
			URL:              postURL,
			Title:            Truncate(title, 220),
			Context:          Truncate(combinedText, 2500),
			Published:        pub,
			Views:            viewsVal,
			ViewsRaw:         viewsRaw,
			ViewsPrecision:   viewsPrec,
			CanonicalChannel: canonicalChan,
			AudienceTag:      audience,
			Forward:          fwd,
			ICSMetadata:      icsMeta,
			OutboundLinks:    DedupeStrings(outbound, 8),
			RegistrationURLs: regURLs,
			RegistrationBots: regBots,
			FilterDecision:   decision,
		})
	})

	return out, 0, nil
}

func tryExplodeDigest(
	body *goquery.Selection,
	rawLines []string,
	combinedText string,
	postURL, canonicalChan string,
	pub *string,
	viewsVal *int64,
	viewsRaw, viewsPrec string,
) []schema.Entry {
	if !digestHeadRE.MatchString(combinedText) && len(rawLines) < 4 {
		return nil
	}
	// Map anchor text -> canonical URL from <a> tags inside body so bullet lines with masked links resolve cleanly.
	anchorURLs := make(map[string]string)
	body.Find("a[href]").Each(func(_ int, a *goquery.Selection) {
		href, ok := a.Attr("href")
		if !ok || !strings.HasPrefix(href, "http") {
			return
		}
		cu := CanonicalURL(href)
		if u, err := url.Parse(cu); err == nil && strings.HasSuffix(strings.ToLower(u.Hostname()), "controller.bot") {
			return
		}
		if t := Norm(a.Text()); t != "" {
			anchorURLs[t] = cu
		}
	})

	type childSpec struct {
		title    string
		url      string
		deadline *string
		relevant bool
	}
	var specs []childSpec
	pubYear := 0
	pubMonth := 0
	if pub != nil && len(*pub) >= 7 {
		pubYear, _ = strconv.Atoi((*pub)[:4])
		pubMonth, _ = strconv.Atoi((*pub)[5:7])
	}

	for _, ln := range rawLines {
		m := digestLineRE.FindStringSubmatch(ln)
		lineBody := ln
		if len(m) == 2 {
			lineBody = Norm(m[1])
		} else if !digestDateRE.MatchString(ln) {
			continue
		}
		// Find URL in this line (plain URL or matched anchor text).
		lineURL := ""
		if pm := PlainURLRE.FindString(lineBody); pm != "" {
			lineURL = CanonicalURL(strings.TrimRight(pm, ".,;:!?"))
		} else {
			for anc, u := range anchorURLs {
				if len(anc) >= 3 && strings.Contains(lineBody, anc) {
					lineURL = u
					break
				}
			}
		}
		if lineURL == "" || strings.HasPrefix(lineURL, "https://t.me/") {
			continue
		}
		var dl *string
		if dm := digestDateRE.FindStringSubmatch(lineBody); len(dm) >= 3 {
			day, _ := strconv.Atoi(dm[1])
			mon, _ := strconv.Atoi(dm[2])
			yr := pubYear
			if len(dm) >= 4 && dm[3] != "" {
				yr, _ = strconv.Atoi(dm[3])
			} else if pubYear > 0 && pubMonth >= 11 && mon <= 2 {
				yr = pubYear + 1
			}
			if yr > 0 && mon >= 1 && mon <= 12 && day >= 1 && day <= 31 {
				s := fmt.Sprintf("%04d-%02d-%02d", yr, mon, day)
				dl = &s
			}
		}
		cleanTitle := Norm(PlainURLRE.ReplaceAllString(lineBody, ""))
		u, _ := url.Parse(lineURL)
		host := ""
		path := ""
		if u != nil {
			host = strings.ToLower(strings.TrimPrefix(u.Hostname(), "www."))
			path = strings.ToLower(u.Path)
		}
		rel := TopicRE.MatchString(cleanTitle) || isRegPlatformHost(host, path)
		specs = append(specs, childSpec{
			title:    cleanTitle,
			url:      lineURL,
			deadline: dl,
			relevant: rel,
		})
	}

	// R05 Explosion Safety Gate: require >= 3 event lines and >= 30% competition/platform relevance
	// (prevents exploding mixed 49-link startup webinar roundups).
	if len(specs) < 3 {
		return nil
	}
	relCount := 0
	for _, sp := range specs {
		if sp.relevant {
			relCount++
		}
	}
	if float64(relCount)/float64(len(specs)) < 0.30 {
		return nil
	}

	children := make([]schema.Entry, 0, relCount)
	seen := make(map[string]bool)
	for _, sp := range specs {
		if !sp.relevant || seen[sp.url] {
			continue
		}
		seen[sp.url] = true
		ctx := sp.title
		if sp.deadline != nil {
			ctx += ". Дедлайн регистрации: " + *sp.deadline
		}
		children = append(children, schema.Entry{
			URL:              sp.url,
			Title:            Truncate(sp.title, 220),
			Context:          Truncate(ctx, 2500),
			Published:        pub,
			Deadline:         sp.deadline,
			Views:            viewsVal,
			ViewsRaw:         viewsRaw,
			ViewsPrecision:   viewsPrec,
			CanonicalChannel: canonicalChan,
			ParentPostURL:    postURL,
			IsDigestChild:    true,
			AudienceTag:      "student_adult",
			RegistrationURLs: []string{sp.url},
			OutboundLinks:    []string{sp.url},
			FilterDecision:   "accept",
		})
	}
	return children
}

func parseViewsPrecision(raw string) (*int64, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, "missing"
	}
	m := viewsNumRE.FindStringSubmatch(s)
	if len(m) != 3 {
		return nil, "missing"
	}
	numStr := strings.ReplaceAll(m[1], ",", ".")
	f, err := strconv.ParseFloat(numStr, 64)
	if err != nil {
		return nil, "missing"
	}
	suffix := strings.ToUpper(m[2])
	switch suffix {
	case "K":
		v := int64(f * 1000)
		return &v, "rounded_display"
	case "M":
		v := int64(f * 1_000_000)
		return &v, "rounded_display"
	default:
		v := int64(f)
		return &v, "exact"
	}
}

func contextAround(text, needle string) string {
	if needle == "" {
		return Truncate(text, 220)
	}
	idx := strings.Index(text, needle)
	if idx < 0 {
		return Truncate(text, 220)
	}
	start := max(0, idx-100)
	end := min(len(text), idx+len(needle)+100)
	return text[start:end]
}

var dataPostAttrRE = regexp.MustCompile(`data-post="([A-Za-z][A-Za-z0-9_]{3,31})/([1-9][0-9]{0,12})"`)

// ExtractTelegramMinMsgID returns the smallest message ID present in a t.me/s/<channel> HTML page
// so callers can paginate older posts via ?before=<minID>. Returns 0 when no messages are found.
func ExtractTelegramMinMsgID(raw []byte) int64 {
	matches := dataPostAttrRE.FindAllSubmatch(raw, -1)
	var minID int64
	for _, m := range matches {
		if len(m) != 3 {
			continue
		}
		id, err := strconv.ParseInt(string(m[2]), 10, 64)
		if err != nil || id <= 0 {
			continue
		}
		if minID == 0 || id < minID {
			minID = id
		}
	}
	return minID
}
