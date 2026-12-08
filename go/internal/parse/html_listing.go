package parse

import (
	"bytes"
	"encoding/xml"
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
)

var (
	hacklistPathRE = regexp.MustCompile(`^/itevents/[^/]+/?$`)
	codenPathRE    = regexp.MustCompile(`^/contests/[^/]+/?$`)
	ictHackSlugRE  = regexp.MustCompile(`(?i)khakaton|hakaton|hack|dataton|datathon|ctf|ml[-_]?cup`)
)

// ParseHTMLListing extracts event links from hacklist, codenrock, and generic HTML pages.
func ParseHTMLListing(kind, finalURL string, raw []byte, contentType string) ([]schema.Entry, int, error) {
	doc, err := goquery.NewDocumentFromReader(ToUTF8Reader(raw, contentType))
	if err != nil {
		return nil, 0, err
	}
	jsonLD := doc.Find(`script[type="application/ld+json"]`).Length()
	baseURL, _ := url.Parse(finalURL)
	out := make([]schema.Entry, 0, 16)
	seen := make(map[string]bool)

	doc.Find("a[href]").Each(func(_ int, a *goquery.Selection) {
		href, ok := a.Attr("href")
		if !ok {
			return
		}
		resolved := ResolveURL(finalURL, href)
		ru, err := url.Parse(resolved)
		if err != nil || (ru.Scheme != "http" && ru.Scheme != "https") {
			return
		}
		t := Norm(a.Text())
		if t == "" || !TopicRE.MatchString(t) {
			return
		}
		match := false
		switch kind {
		case "hacklist":
			match = hacklistPathRE.MatchString(ru.Path) && baseURL != nil && strings.EqualFold(ru.Host, baseURL.Host)
		case "codenrock":
			match = codenPathRE.MatchString(ru.Path) && baseURL != nil && strings.EqualFold(ru.Host, baseURL.Host)
		default:
			match = true
		}
		if !match {
			return
		}
		cu := CanonicalURL(resolved)
		if seen[cu] {
			return
		}
		seen[cu] = true
		ctx := ""
		if kind == "codenrock" {
			ctx = Truncate(t, 2500)
		}
		out = append(out, schema.Entry{
			URL:     cu,
			Title:   Truncate(t, 220),
			Context: ctx,
		})
	})

	if (kind == "codenrock" || kind == "hacklist") && len(out) == 0 && !strings.Contains(finalURL, "calendar/") {
		return nil, jsonLD, errors.New("no catalogue entries parsed")
	}
	return out, jsonLD, nil
}

// ParseMLHMicrodata extracts events from MLH season pages using Schema.org Event Microdata (R02).
func ParseMLHMicrodata(finalURL string, raw []byte, contentType string) ([]schema.Entry, int, error) {
	doc, err := goquery.NewDocumentFromReader(ToUTF8Reader(raw, contentType))
	if err != nil {
		return nil, 0, err
	}
	out := make([]schema.Entry, 0, 24)
	seen := make(map[string]bool)

	doc.Find(`[itemtype="https://schema.org/Event"], [itemtype="http://schema.org/Event"]`).Each(func(_ int, card *goquery.Selection) {
		name := Norm(card.Find(`[itemprop="name"]`).First().Text())
		if name == "" {
			if c, ok := card.Find(`meta[itemprop="name"]`).First().Attr("content"); ok {
				name = Norm(c)
			}
		}
		if name == "" {
			name = Norm(card.Find("h3, h4").First().Text())
		}
		eventURL, _ := card.Find(`meta[itemprop="url"]`).First().Attr("content")
		if eventURL == "" {
			if href, ok := card.Attr("href"); ok {
				eventURL = ResolveURL(finalURL, href)
			} else if href, ok := card.Find("a[href]").First().Attr("href"); ok {
				eventURL = ResolveURL(finalURL, href)
			}
		}
		if name == "" || eventURL == "" {
			return
		}
		cu := CanonicalURL(eventURL)
		if seen[cu] {
			return
		}
		seen[cu] = true

		startRaw, _ := card.Find(`meta[itemprop="startDate"]`).First().Attr("content")
		endRaw, _ := card.Find(`meta[itemprop="endDate"]`).First().Attr("content")
		modeRaw, _ := card.Find(`meta[itemprop="eventAttendanceMode"]`).First().Attr("content")
		locality, _ := card.Find(`meta[itemprop="addressLocality"]`).First().Attr("content")
		region, _ := card.Find(`meta[itemprop="addressRegion"]`).First().Attr("content")
		country, _ := card.Find(`meta[itemprop="addressCountry"]`).First().Attr("content")

		format := "offline"
		if strings.Contains(strings.ToLower(modeRaw), "online") {
			format = "online"
		} else if strings.Contains(strings.ToLower(modeRaw), "mixed") {
			format = "hybrid"
		}
		locParts := []string{}
		for _, p := range []string{Norm(locality), Norm(region), Norm(country)} {
			if p != "" {
				locParts = append(locParts, p)
			}
		}
		location := strings.Join(locParts, ", ")
		audience := "student_adult"
		cardText := Norm(card.Text())
		if strings.Contains(strings.ToLower(cardText), "high school") {
			audience = "school_only"
		}

		ctx := "MLH Hackathon. Format: " + format
		if location != "" {
			ctx += ". Location: " + location
		}
		if startRaw != "" {
			ctx += ". Dates: " + startRaw + " .. " + endRaw
		}

		out = append(out, schema.Entry{
			URL:         cu,
			Title:       Truncate(name, 220),
			Context:     Truncate(ctx, 2500),
			StartDate:   isoDatePrefix(startRaw),
			EndDate:     isoDatePrefix(endRaw),
			Deadline:    isoDatePrefix(startRaw),
			Format:      format,
			Location:    location,
			Organizer:   "Major League Hacking",
			AudienceTag: audience,
			Tags:        []string{"MLH", "Global"},
		})
	})
	return out, 0, nil
}

type xmlURLSet struct {
	URLs []struct {
		Loc     string `xml:"loc"`
		LastMod string `xml:"lastmod"`
	} `xml:"url"`
}

// ParseSitemapXML extracts hackathon URLs from XML sitemaps (hacklist.ru, ict.moscow, ods.ai).
func ParseSitemapXML(kind string, raw []byte) ([]schema.Entry, int, error) {
	var set xmlURLSet
	if err := xml.NewDecoder(bytes.NewReader(raw)).Decode(&set); err != nil {
		return nil, 0, err
	}
	out := make([]schema.Entry, 0, 64)
	seen := make(map[string]bool)

	for _, u := range set.URLs {
		loc := strings.TrimSpace(u.Loc)
		if !strings.HasPrefix(loc, "http://") && !strings.HasPrefix(loc, "https://") {
			continue
		}
		parsed, err := url.Parse(loc)
		if err != nil {
			continue
		}
		keep := false
		switch kind {
		case "hacklist_sitemap":
			keep = hacklistPathRE.MatchString(parsed.Path)
		case "ict_sitemap":
			keep = strings.Contains(parsed.Path, "/event/") && ictHackSlugRE.MatchString(parsed.Path)
		case "ods_sitemap":
			keep = strings.Contains(parsed.Path, "/competitions/")
		default:
			keep = ictHackSlugRE.MatchString(parsed.Path)
		}
		if !keep {
			continue
		}
		cu := CanonicalURL(loc)
		if seen[cu] {
			continue
		}
		seen[cu] = true
		slug := strings.Trim(parsed.Path, "/")
		if idx := strings.LastIndex(slug, "/"); idx >= 0 {
			slug = slug[idx+1:]
		}
		title := strings.ReplaceAll(slug, "-", " ")
		out = append(out, schema.Entry{
			URL:        cu,
			Title:      Truncate(Norm(title), 220),
			Context:    "Sitemap discovery: " + slug,
			Published:  isoDatePrefix(u.LastMod),
			SourceSlug: slug,
		})
	}
	return out, 0, nil
}
