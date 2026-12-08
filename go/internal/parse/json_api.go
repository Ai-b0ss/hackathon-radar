package parse

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
)

var leaderNoiseRE = regexp.MustCompile(`(?i)мастер[- ]класс|защита\s+проект|вебинар|круглый\s+стол|открытая\s+лекция`)

// ParseCodenrockAPI parses GET https://codenrock.com/api/contests?status=active (R02 §3.1).
// Enforces the zero-trap invariant: never sets StatsURL for contest_type=="remote".
func ParseCodenrockAPI(raw []byte) ([]schema.Entry, int, error) {
	var payload struct {
		Contests []struct {
			ID                string `json:"id"`
			Slug              string `json:"slug"`
			Name              string `json:"name"`
			Description       string `json:"description"`
			Type              string `json:"type"`
			Status            string `json:"status"`
			StartRegistration string `json:"startRegistration"`
			EndRegistration   string `json:"endRegistration"`
			StartDate         string `json:"startDate"`
			EndDate           string `json:"endDate"`
			TeamLimit         *int   `json:"teamLimit"`
			MinTeamLimit      *int   `json:"minTeamLimit"`
			Prizes            string `json:"prizes"`
			ContestType       string `json:"contest_type"`
			Location          string `json:"location"`
		} `json:"contests"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, 0, err
	}
	out := make([]schema.Entry, 0, len(payload.Contests))
	for _, c := range payload.Contests {
		slug := strings.TrimSpace(c.Slug)
		name := Norm(c.Name)
		if slug == "" || name == "" {
			continue
		}
		if strings.EqualFold(c.Status, "finished") {
			continue
		}
		u := CanonicalURL("https://codenrock.com/contests/" + slug)
		ctxParts := []string{StripHTML(c.Description)}
		if c.Prizes != "" {
			ctxParts = append(ctxParts, "Призовой фонд: "+Norm(c.Prizes))
		}
		if c.EndRegistration != "" {
			ctxParts = append(ctxParts, "Регистрация до "+c.EndRegistration[:min(10, len(c.EndRegistration))])
		}
		entry := schema.Entry{
			URL:          u,
			Title:        Truncate(name, 220),
			Context:      Truncate(Norm(strings.Join(ctxParts, ". ")), 2500),
			Published:    isoDatePrefix(c.StartRegistration),
			Deadline:     isoDatePrefix(c.EndRegistration),
			StartDate:    isoDatePrefix(c.StartDate),
			EndDate:      isoDatePrefix(c.EndDate),
			PrizeRaw:     Norm(c.Prizes),
			TeamSizeMin:  c.MinTeamLimit,
			TeamSizeMax:  c.TeamLimit,
			Format:       Norm(c.Location),
			Organizer:    "Codenrock",
			SourceSlug:   slug,
			ContestType:  strings.ToLower(strings.TrimSpace(c.ContestType)),
			Tags:         DedupeStrings([]string{"Codenrock", Norm(c.Type)}, 4),
		}
		// R02 Critical Invariant: remote contests return 0 in /stats because registration happens off-platform.
		if entry.ContestType == "remote" {
			entry.CompetitionMetrics = &schema.CompetitionMetrics{CountScope: "unavailable"}
		} else {
			entry.StatsURL = "https://codenrock.com/api/contests/" + slug + "/stats"
		}
		out = append(out, entry)
	}
	return out, 0, nil
}

// ParseCodenrockStats parses GET https://codenrock.com/api/contests/{slug}/stats.
// Enforces the R02 zero-trap invariant: returns unavailable with nil counts for remote contests.
func ParseCodenrockStats(raw []byte, contestType string) *schema.CompetitionMetrics {
	if strings.EqualFold(strings.TrimSpace(contestType), "remote") {
		return &schema.CompetitionMetrics{CountScope: "unavailable"}
	}
	var resp struct {
		Data struct {
			ParticipantsCount int `json:"participantsCount"`
			TeamsCount        int `json:"teamsCount"`
			TasksCount        int `json:"tasksCount"`
			SubmissionsCount  int `json:"submissionsCount"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return &schema.CompetitionMetrics{CountScope: "unavailable"}
	}
	if resp.Data.ParticipantsCount == 0 && resp.Data.TeamsCount == 0 && resp.Data.SubmissionsCount == 0 {
		return &schema.CompetitionMetrics{CountScope: "unavailable"}
	}
	scope := "exact_users"
	if resp.Data.TeamsCount > 0 {
		scope = "exact_teams"
	}
	return &schema.CompetitionMetrics{
		RegisteredUsers:  intPtr(resp.Data.ParticipantsCount),
		ActiveTeams:      intPtr(resp.Data.TeamsCount),
		SubmissionsCount: intPtr(resp.Data.SubmissionsCount),
		CountScope:       scope,
	}
}

// ParseLeaderIDAPI parses GET https://leader-id.ru/api/v4/events/search (R02 §3.2).
func ParseLeaderIDAPI(raw []byte) ([]schema.Entry, int, error) {
	var resp struct {
		Data struct {
			Items []struct {
				ID                  int    `json:"id"`
				FullName            string `json:"full_name"`
				Info                string `json:"info"`
				DateStart           string `json:"date_start"`
				DateEnd             string `json:"date_end"`
				RegistrationEnd     string `json:"registration_date_end"`
				RegistrationStart   string `json:"registration_date_start"`
				Format              string `json:"format"`
				City                string `json:"city"`
				Status              string `json:"status"`
				TeamSizeMin         *int   `json:"team_size_min"`
				TeamSizeMax         *int   `json:"team_size_max"`
				Type                struct {
					ID   int    `json:"id"`
					Name string `json:"name"`
				} `json:"type"`
				Stat struct {
					Participants struct {
						Count *int `json:"count"`
					} `json:"participants"`
				} `json:"stat"`
				Themes []struct {
					Name string `json:"name"`
				} `json:"themes"`
			} `json:"_items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, 0, err
	}
	out := make([]schema.Entry, 0, len(resp.Data.Items))
	seen := make(map[int]bool)
	for _, it := range resp.Data.Items {
		if it.ID <= 0 || seen[it.ID] {
			continue
		}
		seen[it.ID] = true
		name := Norm(it.FullName)
		if name == "" || leaderNoiseRE.MatchString(name) {
			continue
		}
		info := StripHTML(it.Info)
		if it.Type.ID != 88 && !TopicRE.MatchString(name+" "+info) {
			continue
		}
		var metrics *schema.CompetitionMetrics
		if it.Stat.Participants.Count != nil && *it.Stat.Participants.Count > 0 {
			metrics = &schema.CompetitionMetrics{
				RegisteredUsers: intPtr(*it.Stat.Participants.Count),
				CountScope:      "exact_users",
			}
		} else {
			metrics = &schema.CompetitionMetrics{CountScope: "unavailable"}
		}
		var tags []string
		for _, th := range it.Themes {
			if t := Norm(th.Name); t != "" {
				tags = append(tags, t)
			}
		}
		format := "offline"
		if strings.EqualFold(it.Format, "online") {
			format = "online"
		}
		ctx := fmt.Sprintf("%s. Формат: %s. Город: %s. Регистрация до %s",
			info, format, Norm(it.City), strings.TrimSpace(it.RegistrationEnd))
		out = append(out, schema.Entry{
			URL:                fmt.Sprintf("https://leader-id.ru/events/%d", it.ID),
			Title:              Truncate(name, 220),
			Context:            Truncate(Norm(ctx), 2500),
			Published:          isoDatePrefix(it.RegistrationStart),
			Deadline:           isoDatePrefix(it.RegistrationEnd),
			StartDate:          isoDatePrefix(it.DateStart),
			EndDate:            isoDatePrefix(it.DateEnd),
			Format:             format,
			Location:           Norm(it.City),
			TeamSizeMin:        it.TeamSizeMin,
			TeamSizeMax:        it.TeamSizeMax,
			Organizer:          "Leader-ID",
			Tags:               DedupeStrings(append([]string{"Leader-ID"}, tags...), 5),
			CompetitionMetrics: metrics,
			SourceSlug:         strconv.Itoa(it.ID),
		})
	}
	return out, 0, nil
}

// ParseODSNextData parses Next.js __NEXT_DATA__ from ods.ai/competitions or /competitions/{slug} (R02 §3.3).
func ParseODSNextData(raw []byte, contentType string) ([]schema.Entry, int, error) {
	jsonBytes, err := extractNextDataJSON(raw, contentType)
	if err != nil {
		return nil, 0, err
	}
	type odsComp struct {
		ID                string `json:"id"`
		Title             string `json:"title"`
		Slug              string `json:"slug"`
		DurationDays      string `json:"duration_days"`
		ParticipantsCount *int   `json:"participants_count"`
		TeamsCount        *int   `json:"teams_count"`
		SolutionsCount    *int   `json:"solutions_count"`
		RewardCash        int    `json:"reward_cash"`
		Content           string `json:"content"`
		Dates             struct {
			StartDate string `json:"start_date"`
			FinalDate string `json:"final_date"`
		} `json:"dates"`
		Status struct {
			IsActive   bool `json:"is_active"`
			IsFinished bool `json:"is_finished"`
		} `json:"status"`
		Reactions []struct {
			Count int `json:"count"`
		} `json:"reactions"`
	}
	var root struct {
		Props struct {
			PageProps struct {
				ActivePageData struct {
					Competitions []odsComp `json:"competitions"`
				} `json:"activePageData"`
				Competition *odsComp `json:"competition"`
			} `json:"pageProps"`
		} `json:"props"`
	}
	if err := json.Unmarshal(jsonBytes, &root); err != nil {
		return nil, 0, err
	}

	items := root.Props.PageProps.ActivePageData.Competitions
	if root.Props.PageProps.Competition != nil && root.Props.PageProps.Competition.Slug != "" {
		items = append(items, *root.Props.PageProps.Competition)
	}

	out := make([]schema.Entry, 0, len(items))
	seen := make(map[string]bool)
	for _, c := range items {
		if c.Slug == "" || c.Title == "" || seen[c.Slug] || c.Status.IsFinished {
			continue
		}
		seen[c.Slug] = true
		hypeSum := 0
		for _, r := range c.Reactions {
			hypeSum += r.Count
		}
		metrics := &schema.CompetitionMetrics{CountScope: "unavailable"}
		if c.TeamsCount != nil || c.ParticipantsCount != nil {
			metrics.RegisteredUsers = c.ParticipantsCount
			metrics.ActiveTeams = c.TeamsCount
			metrics.SubmissionsCount = c.SolutionsCount
			if hypeSum > 0 {
				metrics.HypeReactions = intPtr(hypeSum)
			}
			if c.TeamsCount != nil && *c.TeamsCount > 0 {
				metrics.CountScope = "exact_teams"
			} else if c.ParticipantsCount != nil && *c.ParticipantsCount > 0 {
				metrics.CountScope = "exact_users"
			}
		}
		prizeRaw := ""
		if c.RewardCash > 0 {
			prizeRaw = fmt.Sprintf("%d ₽", c.RewardCash)
		}
		ctx := fmt.Sprintf("ODS ML Competition (%s). %s", Norm(c.DurationDays), StripHTML(c.Content))
		if prizeRaw != "" {
			ctx = "Призовой фонд: " + prizeRaw + ". " + ctx
		}
		out = append(out, schema.Entry{
			URL:                CanonicalURL("https://ods.ai/competitions/" + c.Slug),
			Title:              Truncate(Norm(c.Title), 220),
			Context:            Truncate(Norm(ctx), 2500),
			Published:          isoDatePrefix(c.Dates.StartDate),
			StartDate:          isoDatePrefix(c.Dates.StartDate),
			EndDate:            isoDatePrefix(c.Dates.FinalDate),
			Deadline:           isoDatePrefix(c.Dates.FinalDate),
			Format:             "online",
			Organizer:          "ODS.ai",
			PrizeRaw:           prizeRaw,
			Tags:               []string{"ML/DS", "ODS"},
			CompetitionMetrics: metrics,
			SourceSlug:         c.Slug,
		})
	}
	return out, 0, nil
}

// ParseDevpostAPI parses GET https://devpost.com/api/hackathons (R02 §3.4).
func ParseDevpostAPI(raw []byte) ([]schema.Entry, int, error) {
	var resp struct {
		Hackathons []struct {
			ID                int    `json:"id"`
			Title             string `json:"title"`
			URL               string `json:"url"`
			OpenState         string `json:"open_state"`
			SubmissionDates   string `json:"submission_period_dates"`
			TimeLeft          string `json:"time_left_to_submission"`
			PrizeAmount       string `json:"prize_amount"`
			Registrations     *int   `json:"registrations_count"`
			OrganizationName  string `json:"organization_name"`
			InviteOnly        bool   `json:"invite_only"`
			WinnersAnnounced  bool   `json:"winners_announced"`
			DisplayedLocation struct {
				Location string `json:"location"`
			} `json:"displayed_location"`
			Themes []struct {
				Name string `json:"name"`
			} `json:"themes"`
		} `json:"hackathons"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, 0, err
	}
	out := make([]schema.Entry, 0, len(resp.Hackathons))
	for _, h := range resp.Hackathons {
		if h.Title == "" || h.URL == "" || h.WinnersAnnounced || h.InviteOnly {
			continue
		}
		if h.OpenState != "" && h.OpenState != "open" && h.OpenState != "upcoming" {
			continue
		}
		// Strip inline HTML like "$<span data-currency-value>120,000</span>" -> "$120,000".
		prizeClean := strings.ReplaceAll(StripHTML(h.PrizeAmount), "$ ", "$")
		prizeClean = strings.ReplaceAll(prizeClean, "₹ ", "₹")
		var metrics *schema.CompetitionMetrics
		if h.Registrations != nil && *h.Registrations > 0 {
			metrics = &schema.CompetitionMetrics{
				RegisteredUsers: intPtr(*h.Registrations),
				CountScope:      "exact_users",
			}
		} else {
			metrics = &schema.CompetitionMetrics{CountScope: "unavailable"}
		}
		format := "offline"
		loc := Norm(h.DisplayedLocation.Location)
		if strings.EqualFold(loc, "online") {
			format = "online"
		}
		var tags []string
		for _, th := range h.Themes {
			if t := Norm(th.Name); t != "" {
				tags = append(tags, t)
			}
		}
		ctx := fmt.Sprintf("Devpost Hackathon (%s). Organizer: %s. Prize: %s. Dates: %s (%s). Location: %s.",
			h.OpenState, Norm(h.OrganizationName), prizeClean, Norm(h.SubmissionDates), Norm(h.TimeLeft), loc)
		out = append(out, schema.Entry{
			URL:                CanonicalURL(h.URL),
			Title:              Truncate(Norm(h.Title), 220),
			Context:            Truncate(Norm(ctx), 2500),
			Format:             format,
			Location:           loc,
			Organizer:          Norm(h.OrganizationName),
			PrizeRaw:           prizeClean,
			Tags:               DedupeStrings(append([]string{"Devpost"}, tags...), 5),
			CompetitionMetrics: metrics,
			SourceSlug:         strconv.Itoa(h.ID),
		})
	}
	return out, 0, nil
}

// ParseKaggleRPC parses POST /api/i/competitions.CompetitionService/ListCompetitions (R02 §3.5).
func ParseKaggleRPC(raw []byte) ([]schema.Entry, int, error) {
	var resp struct {
		Competitions []struct {
			ID               int    `json:"id"`
			CompetitionName  string `json:"competitionName"`
			Title            string `json:"title"`
			DateEnabled      string `json:"dateEnabled"`
			Deadline         string `json:"deadline"`
			MaxTeamSize      *int   `json:"maxTeamSize"`
			TotalTeams       *int   `json:"totalTeams"`
			TotalCompetitors *int   `json:"totalCompetitors"`
			TotalJoinedUsers *int   `json:"totalJoinedUsers"`
			TotalSubmissions *int   `json:"totalSubmissions"`
			Reward           struct {
				ID            string  `json:"id"`
				Quantity      float64 `json:"quantity"`
				Clarification string  `json:"clarification"`
			} `json:"reward"`
			Organization struct {
				Name string `json:"name"`
			} `json:"organization"`
		} `json:"competitions"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, 0, err
	}
	out := make([]schema.Entry, 0, len(resp.Competitions))
	for _, c := range resp.Competitions {
		if c.CompetitionName == "" || c.Title == "" {
			continue
		}
		prizeRaw := ""
		if c.Reward.Quantity > 0 {
			cur := c.Reward.ID
			if cur == "" || strings.EqualFold(cur, "USD") {
				prizeRaw = fmt.Sprintf("$%.0f", c.Reward.Quantity)
			} else {
				prizeRaw = fmt.Sprintf("%.0f %s", c.Reward.Quantity, cur)
			}
		}
		scope := "unavailable"
		if c.TotalTeams != nil && *c.TotalTeams > 0 {
			scope = "exact_teams"
		} else if c.TotalJoinedUsers != nil && *c.TotalJoinedUsers > 0 {
			scope = "joined_only"
		}
		metrics := &schema.CompetitionMetrics{
			RegisteredUsers:   c.TotalJoinedUsers,
			ActiveTeams:       c.TotalTeams,
			ActiveCompetitors: c.TotalCompetitors,
			SubmissionsCount:  c.TotalSubmissions,
			CountScope:        scope,
		}
		ctx := fmt.Sprintf("Kaggle ML Competition. Organizer: %s. Prize: %s. %s. Deadline: %s.",
			Norm(c.Organization.Name), prizeRaw, Norm(c.Reward.Clarification), c.Deadline)
		out = append(out, schema.Entry{
			URL:                CanonicalURL("https://www.kaggle.com/competitions/" + c.CompetitionName),
			Title:              Truncate(Norm(c.Title), 220),
			Context:            Truncate(Norm(ctx), 2500),
			Published:          isoDatePrefix(c.DateEnabled),
			StartDate:          isoDatePrefix(c.DateEnabled),
			Deadline:           isoDatePrefix(c.Deadline),
			EndDate:            isoDatePrefix(c.Deadline),
			Format:             "online",
			Organizer:          Norm(c.Organization.Name),
			PrizeRaw:           prizeRaw,
			TeamSizeMax:        c.MaxTeamSize,
			Tags:               []string{"ML/DS", "Kaggle"},
			CompetitionMetrics: metrics,
			SourceSlug:         c.CompetitionName,
		})
	}
	return out, 0, nil
}

// ParseCTFtimeAPI parses GET https://ctftime.org/api/v1/events/ (R02 §3.6).
func ParseCTFtimeAPI(raw []byte) ([]schema.Entry, int, error) {
	var events []struct {
		ID          int     `json:"id"`
		Title       string  `json:"title"`
		CTFtimeURL  string  `json:"ctftime_url"`
		URL         string  `json:"url"`
		Description string  `json:"description"`
		Start       string  `json:"start"`
		Finish      string  `json:"finish"`
		Participants *int   `json:"participants"`
		Weight      float64 `json:"weight"`
		Onsite      bool    `json:"onsite"`
		Location    string  `json:"location"`
		Organizers  []struct {
			Name string `json:"name"`
		} `json:"organizers"`
	}
	if err := json.Unmarshal(raw, &events); err != nil {
		return nil, 0, err
	}
	out := make([]schema.Entry, 0, len(events))
	for _, ev := range events {
		link := ev.CTFtimeURL
		if link == "" {
			link = ev.URL
		}
		if ev.Title == "" || link == "" {
			continue
		}
		org := ""
		if len(ev.Organizers) > 0 {
			org = Norm(ev.Organizers[0].Name)
		}
		format := "online"
		if ev.Onsite {
			format = "offline"
		}
		metrics := &schema.CompetitionMetrics{CountScope: "unavailable"}
		if ev.Participants != nil && *ev.Participants > 0 {
			metrics.ActiveTeams = intPtr(*ev.Participants)
			metrics.CountScope = "exact_teams"
		}
		if ev.Weight > 0 {
			metrics.PrestigeWeight = floatPtr(ev.Weight)
		}
		var regLinks []string
		if ev.URL != "" && strings.HasPrefix(ev.URL, "http") {
			regLinks = []string{CanonicalURL(ev.URL)}
		}
		ctx := fmt.Sprintf("CTF competition (%s, weight %.1f). %s", format, ev.Weight, StripHTML(ev.Description))
		out = append(out, schema.Entry{
			URL:                CanonicalURL(link),
			Title:              Truncate(Norm(ev.Title), 220),
			Context:            Truncate(Norm(ctx), 2500),
			StartDate:          isoDatePrefix(ev.Start),
			EndDate:            isoDatePrefix(ev.Finish),
			Deadline:           isoDatePrefix(ev.Start),
			Format:             format,
			Location:           Norm(ev.Location),
			Organizer:          org,
			Tags:               []string{"CTF/ИБ", "CTFtime"},
			RegistrationURLs:   regLinks,
			CompetitionMetrics: metrics,
			SourceSlug:         strconv.Itoa(ev.ID),
		})
	}
	return out, 0, nil
}

// ParseZindiAPI parses GET https://api.zindi.africa/v1/competitions (R02 §3.6).
func ParseZindiAPI(raw []byte) ([]schema.Entry, int, error) {
	type zindiItem struct {
		ID                  string `json:"id"`
		Title               string `json:"title"`
		Kind                string `json:"kind"`
		Open                bool   `json:"open"`
		StartTime           string `json:"start_time"`
		EndTime             string `json:"end_time"`
		ParticipationsCount *int   `json:"participations_count"`
		Reward              string `json:"reward"`
		IsAccessRestricted  bool   `json:"is_access_restricted"`
	}
	var items []zindiItem
	var wrapper struct {
		Data []zindiItem `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrapper); err == nil && len(wrapper.Data) > 0 {
		items = wrapper.Data
	} else if err := json.Unmarshal(raw, &items); err != nil {
		return nil, 0, err
	}
	out := make([]schema.Entry, 0, len(items))
	for _, it := range items {
		if !it.Open || it.IsAccessRestricted || it.ID == "" || it.Title == "" {
			continue
		}
		metrics := &schema.CompetitionMetrics{CountScope: "unavailable"}
		if it.ParticipationsCount != nil && *it.ParticipationsCount > 0 {
			metrics.RegisteredUsers = intPtr(*it.ParticipationsCount)
			metrics.CountScope = "exact_users"
		}
		ctx := fmt.Sprintf("Zindi ML Competition. Prize: %s. Dates: %s .. %s.",
			Norm(it.Reward), it.StartTime, it.EndTime)
		out = append(out, schema.Entry{
			URL:                CanonicalURL("https://zindi.africa/competitions/" + it.ID),
			Title:              Truncate(Norm(it.Title), 220),
			Context:            Truncate(Norm(ctx), 2500),
			Published:          isoDatePrefix(it.StartTime),
			StartDate:          isoDatePrefix(it.StartTime),
			EndDate:            isoDatePrefix(it.EndTime),
			Deadline:           isoDatePrefix(it.EndTime),
			Format:             "online",
			Organizer:          "Zindi",
			PrizeRaw:           Norm(it.Reward),
			Tags:               []string{"ML/DS", "Zindi"},
			CompetitionMetrics: metrics,
			SourceSlug:         it.ID,
		})
	}
	return out, 0, nil
}

// ParseCupsAPI parses GET https://cups.online/api_v2/contests/ (R02 §4.1).
func ParseCupsAPI(raw []byte) ([]schema.Entry, int, error) {
	var resp struct {
		Results []struct {
			ID                 int    `json:"id"`
			Name               string `json:"name"`
			Slug               string `json:"slug"`
			Description        string `json:"description"`
			RegistrationFrom   string `json:"registration_from"`
			RegistrationTill   string `json:"registration_till"`
			RegistrationActive bool   `json:"registration_active"`
			RoundSet           []struct {
				Name       string `json:"name"`
				StartDate  string `json:"start_date"`
				FinishDate string `json:"finish_date"`
			} `json:"round_set"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, 0, err
	}
	out := make([]schema.Entry, 0, len(resp.Results))
	for _, c := range resp.Results {
		if c.Slug == "" || c.Name == "" {
			continue
		}
		if !c.RegistrationActive && c.RegistrationTill == "" {
			continue
		}
		var endDate *string
		if len(c.RoundSet) > 0 {
			endDate = isoDatePrefix(c.RoundSet[len(c.RoundSet)-1].FinishDate)
		}
		ctx := fmt.Sprintf("All Cups (%d этапов). Регистрация до %s. %s",
			len(c.RoundSet), strings.TrimSpace(c.RegistrationTill), StripHTML(c.Description))
		out = append(out, schema.Entry{
			URL:        CanonicalURL("https://cups.online/ru/contests/" + c.Slug),
			Title:      Truncate(Norm(c.Name), 220),
			Context:    Truncate(Norm(ctx), 2500),
			Published:  isoDatePrefix(c.RegistrationFrom),
			Deadline:   isoDatePrefix(c.RegistrationTill),
			StartDate:  isoDatePrefix(c.RegistrationFrom),
			EndDate:    endDate,
			Format:     "online",
			Organizer:  "All Cups / VK",
			Tags:       []string{"All Cups"},
			SourceSlug: c.Slug,
		})
	}
	return out, 0, nil
}

// ParseICTNextData parses Next.js __NEXT_DATA__ on ict.moscow/events/ or /event/{slug}/ (R02 §4.3).
func ParseICTNextData(raw []byte, contentType string) ([]schema.Entry, int, error) {
	jsonBytes, err := extractNextDataJSON(raw, contentType)
	if err != nil {
		return nil, 0, err
	}
	var root map[string]any
	if err := json.Unmarshal(jsonBytes, &root); err != nil {
		return nil, 0, err
	}
	var rawEvents []map[string]any
	collectICTEventObjects(root, &rawEvents)

	out := make([]schema.Entry, 0, len(rawEvents))
	seen := make(map[string]bool)
	for _, ev := range rawEvents {
		title := Norm(asStr(ev["title"]))
		u := strings.TrimSpace(asStr(ev["url"]))
		if title == "" || u == "" {
			continue
		}
		if !TopicRE.MatchString(title + " " + u) {
			continue
		}
		cu := CanonicalURL(u)
		if seen[cu] {
			continue
		}
		seen[cu] = true
		var startDate, endDate *string
		if dr, ok := ev["date_range"].(map[string]any); ok {
			startDate = isoDatePrefix(asStr(dr["start"]))
			endDate = isoDatePrefix(asStr(dr["finish"]))
		}
		format := "offline"
		if b, ok := ev["isOnline"].(bool); ok && b {
			format = "online"
		}
		org := ""
		if o, ok := ev["organizer"].(map[string]any); ok {
			org = Norm(asStr(o["name"]))
		}
		var regLinks []string
		if src, ok := ev["source"].(map[string]any); ok {
			if su := strings.TrimSpace(asStr(src["url"])); strings.HasPrefix(su, "http") {
				regLinks = []string{CanonicalURL(su)}
			}
		}
		ctx := fmt.Sprintf("ICT.Moscow. Организатор: %s. Формат: %s. Локация: %s.",
			org, format, Norm(asStr(ev["location"])))
		out = append(out, schema.Entry{
			URL:              cu,
			Title:            Truncate(title, 220),
			Context:          Truncate(Norm(ctx), 2500),
			StartDate:        startDate,
			EndDate:          endDate,
			Deadline:         startDate,
			Format:           format,
			Location:         Norm(asStr(ev["location"])),
			Organizer:        org,
			RegistrationURLs: regLinks,
			Tags:             []string{"ICT.Moscow"},
		})
	}
	return out, 0, nil
}

func collectICTEventObjects(node any, out *[]map[string]any) {
	switch v := node.(type) {
	case map[string]any:
		if _, hasTitle := v["title"]; hasTitle {
			if _, hasDR := v["date_range"]; hasDR {
				*out = append(*out, v)
				return
			}
		}
		for _, child := range v {
			collectICTEventObjects(child, out)
		}
	case []any:
		for _, child := range v {
			collectICTEventObjects(child, out)
		}
	}
}

// ParseTaikaiGraphQL parses POST https://api.taikai.network/api/graphql (R02 §4.5).
func ParseTaikaiGraphQL(raw []byte) ([]schema.Entry, int, error) {
	var resp struct {
		Data struct {
			Challenges []struct {
				ID       string  `json:"id"`
				Slug     string  `json:"slug"`
				Name     string  `json:"name"`
				Prize    float64 `json:"prize"`
				IsPublic bool    `json:"isPublic"`
				IsClosed bool    `json:"isClosed"`
				Steps    []struct {
					Name      string `json:"name"`
					StartDate string `json:"startDate"`
				} `json:"steps"`
			} `json:"challenges"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, 0, err
	}
	out := make([]schema.Entry, 0, len(resp.Data.Challenges))
	for _, ch := range resp.Data.Challenges {
		if !ch.IsPublic || ch.IsClosed || ch.Name == "" || ch.Slug == "" {
			continue
		}
		prizeRaw := ""
		if ch.Prize > 0 {
			prizeRaw = fmt.Sprintf("$%.0f", ch.Prize)
		}
		var deadline *string
		for _, st := range ch.Steps {
			if strings.Contains(strings.ToLower(st.Name), "registration") ||
				strings.Contains(strings.ToLower(st.Name), "submission") {
				deadline = isoDatePrefix(st.StartDate)
			}
		}
		out = append(out, schema.Entry{
			URL:        CanonicalURL("https://taikai.network/en/challenges/" + ch.Slug),
			Title:      Truncate(Norm(ch.Name), 220),
			Context:    fmt.Sprintf("TAIKAI Hackathon. Prize: %s.", prizeRaw),
			Deadline:   deadline,
			Format:     "online",
			Organizer:  "TAIKAI",
			PrizeRaw:   prizeRaw,
			Tags:       []string{"TAIKAI"},
			SourceSlug: ch.Slug,
		})
	}
	return out, 0, nil
}

// ParseLotvaAPI parses the hackathons.lotva.ru OpenAPI HackathonFull schema (R02 §5.1).
// Supports raw JSON array, {"items":[...]}, or {"hackathons":[...]}.
func ParseLotvaAPI(raw []byte) ([]schema.Entry, int, error) {
	type lotvaItem struct {
		ID                   any    `json:"id"`
		Name                 string `json:"name"`
		Title                string `json:"title"`
		URL                  string `json:"url"`
		Link                 string `json:"link"`
		Description          string `json:"description"`
		DateStart            string `json:"dateStart"`
		DateEnd              string `json:"dateEnd"`
		RegistrationDeadline string `json:"registration_deadline"`
		Format               string `json:"format"`
		Location             string `json:"location"`
		ParticipantCount     *int   `json:"participantCount"`
		TeamSize             string `json:"team_size"`
		Prizes               []any  `json:"prizes"`
		Tracks               []any  `json:"tracks"`
		IsActual             *bool  `json:"isActual"`
	}
	var items []lotvaItem
	if err := json.Unmarshal(raw, &items); err != nil {
		var wrapped struct {
			Items      []lotvaItem `json:"items"`
			Hackathons []lotvaItem `json:"hackathons"`
			Data       []lotvaItem `json:"data"`
		}
		if err2 := json.Unmarshal(raw, &wrapped); err2 != nil {
			return nil, 0, err2
		}
		switch {
		case len(wrapped.Hackathons) > 0:
			items = wrapped.Hackathons
		case len(wrapped.Items) > 0:
			items = wrapped.Items
		default:
			items = wrapped.Data
		}
	}
	out := make([]schema.Entry, 0, len(items))
	for _, it := range items {
		if it.IsActual != nil && !*it.IsActual {
			continue
		}
		title := Norm(it.Name)
		if title == "" {
			title = Norm(it.Title)
		}
		link := strings.TrimSpace(it.URL)
		if link == "" {
			link = strings.TrimSpace(it.Link)
		}
		if link == "" && it.ID != nil {
			link = fmt.Sprintf("https://hackathons.lotva.ru/hackathons/%v", it.ID)
		}
		if title == "" || link == "" {
			continue
		}
		var prizeParts []string
		for _, p := range it.Prizes {
			if s := Norm(fmt.Sprintf("%v", p)); s != "" {
				prizeParts = append(prizeParts, s)
			}
		}
		prizeRaw := strings.Join(prizeParts, "; ")
		metrics := &schema.CompetitionMetrics{CountScope: "unavailable"}
		if it.ParticipantCount != nil && *it.ParticipantCount > 0 {
			metrics.RegisteredUsers = intPtr(*it.ParticipantCount)
			metrics.CountScope = "exact_users"
		}
		ctx := StripHTML(it.Description)
		if prizeRaw != "" {
			ctx = "Призы: " + prizeRaw + ". " + ctx
		}
		if it.RegistrationDeadline != "" {
			ctx += " Регистрация до " + it.RegistrationDeadline
		}
		out = append(out, schema.Entry{
			URL:                CanonicalURL(link),
			Title:              Truncate(title, 220),
			Context:            Truncate(Norm(ctx), 2500),
			StartDate:          isoDatePrefix(it.DateStart),
			EndDate:            isoDatePrefix(it.DateEnd),
			Deadline:           isoDatePrefix(it.RegistrationDeadline),
			Format:             Norm(it.Format),
			Location:           Norm(it.Location),
			PrizeRaw:           prizeRaw,
			Tags:               []string{"Lotva"},
			CompetitionMetrics: metrics,
		})
	}
	return out, 0, nil
}

// ParseGenericJSON parses generic JSON item arrays (fallback for arbitrary JSON APIs).
func ParseGenericJSON(finalURL string, raw []byte) ([]schema.Entry, int, error) {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, 0, err
	}
	var items []any
	switch v := parsed.(type) {
	case []any:
		items = v
	case map[string]any:
		for _, k := range []string{"items", "events", "hackathons", "contests", "results", "data"} {
			if arr, ok := v[k].([]any); ok {
				items = arr
				break
			}
		}
	}
	out := make([]schema.Entry, 0, len(items))
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		title := Norm(firstNonEmpty(asStr(m["title"]), asStr(m["name"])))
		link := strings.TrimSpace(firstNonEmpty(asStr(m["url"]), asStr(m["link"]), asStr(m["href"])))
		desc := StripHTML(firstNonEmpty(asStr(m["description"]), asStr(m["summary"]), asStr(m["context"])))
		if title == "" || link == "" {
			continue
		}
		if !strings.HasPrefix(link, "http") {
			link = ResolveURL(finalURL, link)
		}
		out = append(out, schema.Entry{
			URL:     CanonicalURL(link),
			Title:   Truncate(title, 220),
			Context: Truncate(desc, 2500),
		})
	}
	return out, 0, nil
}

func extractNextDataJSON(raw []byte, contentType string) ([]byte, error) {
	doc, err := goquery.NewDocumentFromReader(ToUTF8Reader(raw, contentType))
	if err != nil {
		return nil, err
	}
	txt := strings.TrimSpace(doc.Find(`script#__NEXT_DATA__`).First().Text())
	if txt == "" {
		return nil, fmt.Errorf("missing __NEXT_DATA__ script")
	}
	return []byte(txt), nil
}

func asStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
