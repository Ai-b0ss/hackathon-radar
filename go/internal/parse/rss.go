package parse

import (
	"bytes"
	"strings"

	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
	"github.com/mmcdole/gofeed"
)

// ParseRSS parses RSS 0.9x/2.0, Atom, and JSON Feed payloads via gofeed.
func ParseRSS(raw []byte) ([]schema.Entry, int, error) {
	fp := gofeed.NewParser()
	feed, err := fp.Parse(bytes.NewReader(raw))
	if err != nil {
		return nil, 0, err
	}
	out := make([]schema.Entry, 0, len(feed.Items))
	seen := make(map[string]bool)
	for _, item := range feed.Items {
		title := Norm(item.Title)
		link := strings.TrimSpace(item.Link)
		desc := StripHTML(item.Description)
		if desc == "" && item.Content != "" {
			desc = StripHTML(item.Content)
		}
		if !TopicRE.MatchString(title+" "+desc) ||
			(!strings.HasPrefix(link, "http://") && !strings.HasPrefix(link, "https://")) {
			continue
		}
		cu := CanonicalURL(link)
		if seen[cu] {
			continue
		}
		seen[cu] = true
		var pub *string
		if item.PublishedParsed != nil {
			s := item.PublishedParsed.UTC().Format("2006-01-02")
			pub = &s
		} else if item.UpdatedParsed != nil {
			s := item.UpdatedParsed.UTC().Format("2006-01-02")
			pub = &s
		}
		out = append(out, schema.Entry{
			URL:       cu,
			Title:     Truncate(title, 220),
			Context:   Truncate(desc, 2500),
			Published: pub,
		})
	}
	return out, 0, nil
}
