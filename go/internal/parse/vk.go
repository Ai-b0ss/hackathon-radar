package parse

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"regexp"
	"strings"
	"time"

	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
)

var vkWikiLinkRE = regexp.MustCompile(`\[(https?://[^|\]]+)\|([^\]]+)\]`)

// ParseVKSSR parses public VK community pages via embedded SSR apiPrefetchCache JSON (R05 Module 7).
func ParseVKSSR(raw []byte, slug string) ([]schema.Entry, int, error) {
	jsonBytes, err := extractBalancedJSONObject(raw, `{"apiPrefetchCache"`)
	if err != nil {
		return nil, 0, err
	}
	var cache struct {
		APIPrefetchCache []struct {
			Method   string          `json:"method"`
			Response json.RawMessage `json:"response"`
		} `json:"apiPrefetchCache"`
	}
	if err := json.Unmarshal(jsonBytes, &cache); err != nil {
		return nil, 0, err
	}

	type vkAttachment struct {
		Type string `json:"type"`
		Link *struct {
			URL         string `json:"url"`
			Title       string `json:"title"`
			Description string `json:"description"`
		} `json:"link"`
	}
	type vkPost struct {
		ID          int            `json:"id"`
		OwnerID     int            `json:"owner_id"`
		Date        int64          `json:"date"`
		Text        string         `json:"text"`
		Attachments []vkAttachment `json:"attachments"`
		CopyHistory []struct {
			ID          int            `json:"id"`
			OwnerID     int            `json:"owner_id"`
			Text        string         `json:"text"`
			Attachments []vkAttachment `json:"attachments"`
		} `json:"copy_history"`
		Views *struct {
			Count int64 `json:"count"`
		} `json:"views"`
	}

	var groupID int
	var groupName string
	var wallItems []vkPost

	for _, entry := range cache.APIPrefetchCache {
		switch entry.Method {
		case "groups.getById":
			var grpResp struct {
				Groups []struct {
					ID   int    `json:"id"`
					Name string `json:"name"`
				} `json:"groups"`
			}
			if json.Unmarshal(entry.Response, &grpResp) == nil && len(grpResp.Groups) > 0 {
				groupID = grpResp.Groups[0].ID
				groupName = Norm(grpResp.Groups[0].Name)
			} else {
				var grpArr []struct {
					ID   int    `json:"id"`
					Name string `json:"name"`
				}
				if json.Unmarshal(entry.Response, &grpArr) == nil && len(grpArr) > 0 {
					groupID = grpArr[0].ID
					groupName = Norm(grpArr[0].Name)
				}
			}
		case "wall.get":
			var wallResp struct {
				Items []vkPost `json:"items"`
			}
			if json.Unmarshal(entry.Response, &wallResp) == nil {
				wallItems = wallResp.Items
			}
		}
	}

	if len(wallItems) == 0 {
		return nil, 0, errors.New("vk ssr: no wall.get items found")
	}

	out := make([]schema.Entry, 0, len(wallItems))
	for _, it := range wallItems {
		ownerID := it.OwnerID
		if ownerID == 0 && groupID > 0 {
			ownerID = -groupID
		}
		postURL := fmt.Sprintf("https://vk.com/wall%d_%d", ownerID, it.ID)
		rawText := html.UnescapeString(it.Text)
		attachments := it.Attachments

		var fwd *schema.ForwardProvenance
		if len(it.CopyHistory) > 0 {
			ch := it.CopyHistory[0]
			if strings.TrimSpace(rawText) == "" {
				rawText = html.UnescapeString(ch.Text)
			} else if strings.TrimSpace(ch.Text) != "" {
				rawText += "\n" + html.UnescapeString(ch.Text)
			}
			attachments = append(attachments, ch.Attachments...)
			fwd = &schema.ForwardProvenance{
				IsForwarded: true,
				OriginURL:   fmt.Sprintf("https://vk.com/wall%d_%d", ch.OwnerID, ch.ID),
			}
		}

		// Extract wiki links [https://...|label], attachment links, and plain URLs.
		var extracted []schema.ExtractedLink
		for _, m := range vkWikiLinkRE.FindAllStringSubmatch(rawText, -1) {
			cu, hadErid := CanonicalURLWithMeta(m[1])
			extracted = append(extracted, ScoreAndClassifyLink(m[1], cu, "text_a", m[2], rawText, hadErid, 0))
		}
		cleanText := vkWikiLinkRE.ReplaceAllString(rawText, "$2 ($1)")

		for _, att := range attachments {
			if att.Type == "link" && att.Link != nil && strings.HasPrefix(att.Link.URL, "http") {
				cu, hadErid := CanonicalURLWithMeta(att.Link.URL)
				extracted = append(extracted, ScoreAndClassifyLink(att.Link.URL, cu, "vk_attachment", att.Link.Title, att.Link.Description, hadErid, 0))
				if att.Link.Title != "" {
					cleanText += " " + att.Link.Title
				}
			}
		}
		for _, pm := range PlainURLRE.FindAllString(cleanText, -1) {
			clean := strings.TrimRight(pm, ".,;:!?")
			cu, hadErid := CanonicalURLWithMeta(clean)
			extracted = append(extracted, ScoreAndClassifyLink(clean, cu, "plain_text", "", contextAround(cleanText, clean), hadErid, 0))
		}

		normText := Norm(cleanText)
		if normText == "" {
			continue
		}
		decision, _ := EvaluatePostFilters(normText, false, false)
		if decision != "accept" {
			continue
		}

		var pub *string
		if it.Date > 0 {
			s := time.Unix(it.Date, 0).UTC().Format("2006-01-02")
			pub = &s
		}
		var views *int64
		viewsPrec := "missing"
		viewsRaw := ""
		if it.Views != nil && it.Views.Count > 0 {
			v := it.Views.Count
			views = &v
			viewsPrec = "exact"
			viewsRaw = fmt.Sprintf("%d", v)
		}

		regURLs, regBots := RankRegistrationLinks(extracted, postURL)
		var outbound []string
		for _, l := range extracted {
			if l.Kind != "social_media" {
				outbound = append(outbound, l.FinalURL)
			}
		}

		// Title = first non-empty line.
		title := normText
		for _, ln := range strings.Split(rawText, "\n") {
			if t := Norm(vkWikiLinkRE.ReplaceAllString(ln, "$2")); t != "" {
				title = t
				break
			}
		}

		audience := "student_adult"
		if SchoolOnlyRE.MatchString(normText) {
			audience = "school_only"
		}

		out = append(out, schema.Entry{
			URL:              postURL,
			Title:            Truncate(title, 220),
			Context:          Truncate(normText, 2500),
			Published:        pub,
			Organizer:        groupName,
			Views:            views,
			ViewsRaw:         viewsRaw,
			ViewsPrecision:   viewsPrec,
			CanonicalChannel: "vk/" + strings.TrimSpace(slug),
			AudienceTag:      audience,
			Forward:          fwd,
			OutboundLinks:    DedupeStrings(outbound, 8),
			RegistrationURLs: regURLs,
			RegistrationBots: regBots,
			FilterDecision:   decision,
		})
	}
	return out, 0, nil
}

// extractBalancedJSONObject locates marker in raw HTML and slices one balanced JSON object.
func extractBalancedJSONObject(raw []byte, marker string) ([]byte, error) {
	s := string(raw)
	start := strings.Index(s, marker)
	if start < 0 {
		return nil, errors.New("vk ssr: apiPrefetchCache marker not found")
	}
	depth := 0
	inStr := false
	escaped := false
	for i := start; i < len(s); i++ {
		ch := s[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return []byte(s[start : i+1]), nil
			}
		}
	}
	return nil, errors.New("vk ssr: unbalanced apiPrefetchCache JSON")
}
