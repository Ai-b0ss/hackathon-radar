package parse

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
)

var metaRefreshURLRE = regexp.MustCompile(`(?i)url\s*=\s*['"]?([^'";\s]+)`)

// ParseDetail extracts structured event evidence from a Stage-2 detail or registration page.
// Crucially extracts JSON-LD Event blocks and embedded state keys (__NEXT_DATA__/__NUXT__)
// BEFORE stripping <script> elements (R01 & R03).
func ParseDetail(finalURL string, raw []byte, contentType string) (*schema.DetailPayload, int, error) {
	doc, err := goquery.NewDocumentFromReader(ToUTF8Reader(raw, contentType))
	if err != nil {
		return nil, 0, err
	}

	payload := &schema.DetailPayload{}

	// 1. Extract <meta http-equiv="refresh"> (e.g., rosatom.ru -> /index.html).
	doc.Find(`meta[http-equiv]`).Each(func(_ int, m *goquery.Selection) {
		he, _ := m.Attr("http-equiv")
		if strings.EqualFold(strings.TrimSpace(he), "refresh") {
			if content, ok := m.Attr("content"); ok {
				if match := metaRefreshURLRE.FindStringSubmatch(content); len(match) == 2 {
					payload.MetaRefreshURL = ResolveURL(finalURL, match[1])
				}
			}
		}
	})

	// 2. Meta description.
	if desc, ok := doc.Find(`meta[name="description"], meta[property="og:description"]`).First().Attr("content"); ok {
		payload.MetaDescription = Truncate(Norm(desc), 1000)
	}

	// 3. Extract Schema.org JSON-LD events BEFORE decomposing <script>.
	jsonLDNodes := doc.Find(`script[type="application/ld+json"]`)
	jsonLDCount := jsonLDNodes.Length()
	jsonLDNodes.Each(func(_ int, s *goquery.Selection) {
		txt := strings.TrimSpace(s.Text())
		if txt == "" {
			return
		}
		var parsed any
		if err := json.Unmarshal([]byte(txt), &parsed); err != nil {
			return
		}
		collectEventJSONLD(parsed, &payload.JSONLDEvents)
	})

	// 4. Detect embedded SSR state payloads (__NEXT_DATA__, __NUXT__).
	if doc.Find(`script#__NEXT_DATA__`).Length() > 0 {
		payload.EmbeddedStateKeys = append(payload.EmbeddedStateKeys, "__NEXT_DATA__")
	}
	if strings.Contains(string(raw), "__NUXT__") {
		payload.EmbeddedStateKeys = append(payload.EmbeddedStateKeys, "__NUXT__")
	}

	// 5. Select main content container.
	parsedURL, _ := url.Parse(finalURL)
	var body *goquery.Selection
	if parsedURL != nil && strings.EqualFold(parsedURL.Hostname(), "t.me") {
		body = doc.Find(".tgme_widget_message_text").First()
	}
	if body == nil || body.Length() == 0 {
		if a := doc.Find("article").First(); a.Length() > 0 {
			body = a
		} else if m := doc.Find("main").First(); m.Length() > 0 {
			body = m
		} else {
			body = doc.Find("body").First()
		}
	}

	// 6. Clean noise tags and extract title, evidence blocks, and registration links.
	title := Norm(doc.Find("title").First().Text())
	if body != nil && body.Length() > 0 {
		body.Find("script,style,noscript,nav,footer,header,aside,svg").Remove()
		if h1 := Norm(body.Find("h1").First().Text()); h1 != "" {
			title = h1
		}
		seenBlocks := make(map[string]bool)
		body.Find("h1,h2,h3,p,li,dt,dd,tr").Each(func(_ int, el *goquery.Selection) {
			t := Norm(el.Text())
			if t == "" || seenBlocks[t] {
				return
			}
			if SignalRE.MatchString(t) && len(payload.EvidenceBlocks) < 18 {
				seenBlocks[t] = true
				payload.EvidenceBlocks = append(payload.EvidenceBlocks, Truncate(t, 1200))
			}
		})

		fullText := Norm(body.Text())
		payload.FullText = Truncate(fullText, 8000)
		if len(payload.EvidenceBlocks) == 0 && fullText != "" {
			payload.EvidenceBlocks = append(payload.EvidenceBlocks, Truncate(fullText, 3500))
		}

		// Extract outbound registration links.
		var regLinks []string
		body.Find("a[href]").Each(func(_ int, a *goquery.Selection) {
			anchor := Norm(a.Text())
			if !RegCTARE.MatchString(anchor) {
				return
			}
			href, ok := a.Attr("href")
			if !ok {
				return
			}
			resolved := CanonicalURL(ResolveURL(finalURL, href))
			ru, err := url.Parse(resolved)
			if err != nil || ru.Scheme != "https" {
				return
			}
			host := strings.ToLower(ru.Hostname())
			if host == "t.me" || host == "max.ru" || host == "telega.in" || resolved == CanonicalURL(finalURL) {
				return
			}
			regLinks = append(regLinks, resolved)
		})
		payload.RegistrationLinks = DedupeStrings(regLinks, 5)
	}

	// Augment evidence blocks with JSON-LD event fields if DOM was sparse.
	for _, ev := range payload.JSONLDEvents {
		if name, ok := ev["name"].(string); ok && title == "" {
			title = Norm(name)
		}
		if desc, ok := ev["description"].(string); ok && desc != "" {
			payload.EvidenceBlocks = append(payload.EvidenceBlocks, Truncate(Norm(desc), 1200))
		}
		if evURL, ok := ev["url"].(string); ok && strings.HasPrefix(evURL, "https://") {
			payload.RegistrationLinks = DedupeStrings(append(payload.RegistrationLinks, CanonicalURL(evURL)), 5)
		}
	}

	payload.Title = Truncate(title, 220)
	return payload, jsonLDCount, nil
}

func collectEventJSONLD(node any, out *[]map[string]any) {
	switch v := node.(type) {
	case map[string]any:
		if isSchemaEventType(v["@type"]) {
			*out = append(*out, v)
		}
		if graph, ok := v["@graph"]; ok {
			collectEventJSONLD(graph, out)
		}
	case []any:
		for _, item := range v {
			collectEventJSONLD(item, out)
		}
	}
}

func isSchemaEventType(t any) bool {
	switch v := t.(type) {
	case string:
		return strings.EqualFold(v, "Event") || strings.EqualFold(v, "Hackathon") || strings.EqualFold(v, "EducationEvent")
	case []any:
		for _, elem := range v {
			if isSchemaEventType(elem) {
				return true
			}
		}
	}
	return false
}
