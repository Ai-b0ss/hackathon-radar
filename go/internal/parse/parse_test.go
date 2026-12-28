package parse

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/text/encoding/charmap"
)

func TestParseAllR02StructuredAPIs(t *testing.T) {
	// 1. Codenrock API + Zero-Trap guard for contest_type == "remote"
	cnrJSON := []byte(`{
		"contests": [
			{
				"slug": "hahaton-3d-2026",
				"name": "Хахатон в 3D 2026",
				"description": "Онлайн хакатон по 3D",
				"type": "hackathon",
				"status": "active",
				"startRegistration": "2026-11-27T16:00:00Z",
				"endRegistration": "2026-12-23T20:59:59Z",
				"prizes": "500 000 ₽",
				"contest_type": "hackathon",
				"location": "online"
			},
			{
				"slug": "pervyy-kaliningradskiy-ii-khakaton",
				"name": "Первый Калининградский ИИ-хакатон",
				"description": "Гибридный хакатон",
				"type": "hackathon",
				"status": "active",
				"endRegistration": "2026-12-13T20:59:59Z",
				"prizes": "270 000 ₽",
				"contest_type": "remote",
				"location": "hybrid"
			}
		]
	}`)
	cnrEntries, _, err := ParseCodenrockAPI(cnrJSON)
	if err != nil || len(cnrEntries) != 2 {
		t.Fatalf("ParseCodenrockAPI failed: len=%d err=%v", len(cnrEntries), err)
	}
	if cnrEntries[0].StatsURL == "" {
		t.Fatalf("expected native codenrock contest to have StatsURL")
	}
	if cnrEntries[1].StatsURL != "" || cnrEntries[1].CompetitionMetrics == nil || cnrEntries[1].CompetitionMetrics.CountScope != "unavailable" {
		t.Fatalf("remote codenrock contest must NOT set StatsURL and must emit unavailable metrics: %+v", cnrEntries[1])
	}
	// Verify ParseCodenrockStats never leaks 0 for remote contests, and parses native counts accurately.
	mRemote := ParseCodenrockStats([]byte(`{"data":{"participantsCount":0,"teamsCount":0}}`), "remote")
	if mRemote.RegisteredUsers != nil || mRemote.ActiveTeams != nil || mRemote.CountScope != "unavailable" {
		t.Fatalf("zero-trap violated for remote contest: %+v", mRemote)
	}
	mNative := ParseCodenrockStats([]byte(`{"data":{"participantsCount":294,"teamsCount":215,"submissionsCount":569}}`), "hackathon")
	if mNative.RegisteredUsers == nil || *mNative.RegisteredUsers != 294 || *mNative.ActiveTeams != 215 || mNative.CountScope != "exact_teams" {
		t.Fatalf("unexpected native codenrock stats: %+v", mNative)
	}

	// 2. Leader-ID API (real participant counts + noise filtering)
	leaderJSON := []byte(`{"data":{"_items":[
		{"id":625405,"full_name":"Хакатон Пермь ИИ 2026","date_start":"2026-12-08 10:00:00","registration_date_end":"2026-12-09 20:00:00","format":"place","city":"Пермь","type":{"id":88,"name":"Хакатон"},"stat":{"participants":{"count":404}}},
		{"id":625999,"full_name":"Мастер-класс №4 по презентациям","date_start":"2026-12-10","type":{"id":88,"name":"Хакатон"},"stat":{"participants":{"count":12}}}
	]}}`)
	leaderEntries, _, err := ParseLeaderIDAPI(leaderJSON)
	if err != nil || len(leaderEntries) != 1 {
		t.Fatalf("ParseLeaderIDAPI failed: len=%d err=%v", len(leaderEntries), err)
	}
	if leaderEntries[0].CompetitionMetrics == nil || *leaderEntries[0].CompetitionMetrics.RegisteredUsers != 404 {
		t.Fatalf("expected 404 participants from Leader-ID: %+v", leaderEntries[0].CompetitionMetrics)
	}

	// 3. ODS.ai __NEXT_DATA__
	odsHTML := []byte(`<html><body><script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{"activePageData":{"competitions":[{"title":"Avito ML cup 2026","slug":"avitotechrecsys2026","dates":{"start_date":"2026-10-28T09:00:00Z","final_date":"2026-12-09T09:00:00Z"},"status":{"is_active":true,"is_finished":false},"participants_count":2012,"teams_count":1642,"solutions_count":14792,"reactions":[{"emoji":"fire","count":48},{"emoji":"peperun","count":26}]}]}}}}</script></body></html>`)
	odsEntries, _, err := ParseODSNextData(odsHTML, "text/html")
	if err != nil || len(odsEntries) != 1 || *odsEntries[0].CompetitionMetrics.ActiveTeams != 1642 || *odsEntries[0].CompetitionMetrics.HypeReactions != 74 {
		t.Fatalf("ParseODSNextData failed: %+v err=%v", odsEntries, err)
	}

	// 4. Devpost API (strips inline HTML from prize_amount, filters invite_only)
	devpostJSON := []byte(`{"hackathons":[
		{"id":31572,"title":"Codegeist 2026","url":"https://codegeist2026.devpost.com/","open_state":"open","displayed_location":{"location":"Online"},"prize_amount":"$<span data-currency-value>120,000</span>","registrations_count":8667,"organization_name":"Atlassian","invite_only":false},
		{"id":99999,"title":"Secret Private Hack","url":"https://priv.devpost.com/","open_state":"open","invite_only":true}
	]}`)
	dpEntries, _, err := ParseDevpostAPI(devpostJSON)
	if err != nil || len(dpEntries) != 1 || dpEntries[0].PrizeRaw != "$120,000" || *dpEntries[0].CompetitionMetrics.RegisteredUsers != 8667 {
		t.Fatalf("ParseDevpostAPI failed: %+v err=%v", dpEntries, err)
	}

	// 5. Kaggle RPC
	kaggleJSON := []byte(`{"totalResults":1,"competitions":[{"id":178013,"competitionName":"physical-exam","title":"Google Agent Harness","dateEnabled":"2026-11-09T19:19:06Z","deadline":"2027-01-05T23:59:59Z","reward":{"id":"USD","quantity":400000},"maxTeamSize":5,"totalTeams":215,"totalCompetitors":218,"totalJoinedUsers":8076,"totalSubmissions":215}]}`)
	kgEntries, _, err := ParseKaggleRPC(kaggleJSON)
	if err != nil || len(kgEntries) != 1 || *kgEntries[0].CompetitionMetrics.ActiveTeams != 215 || *kgEntries[0].CompetitionMetrics.RegisteredUsers != 8076 || kgEntries[0].PrizeRaw != "$400000" {
		t.Fatalf("ParseKaggleRPC failed: %+v err=%v", kgEntries, err)
	}

	// 6. CTFtime API
	ctfJSON := []byte(`[{"id":3367,"title":"niteCTF 2026","ctftime_url":"https://ctftime.org/event/3367/","start":"2026-12-11T12:00:00+00:00","finish":"2026-12-13T12:00:00+00:00","participants":267,"weight":59.0,"onsite":false,"organizers":[{"name":"Cryptonite"}]}]`)
	ctfEntries, _, err := ParseCTFtimeAPI(ctfJSON)
	if err != nil || len(ctfEntries) != 1 || *ctfEntries[0].CompetitionMetrics.ActiveTeams != 267 || *ctfEntries[0].CompetitionMetrics.PrestigeWeight != 59.0 {
		t.Fatalf("ParseCTFtimeAPI failed: %+v err=%v", ctfEntries, err)
	}

	// 7. Zindi API
	zindiJSON := []byte(`{"data":[{"id":"amd-safety","title":"AMD Global Physical AI Safety","open":true,"start_time":"2026-11-09T13:00:00Z","end_time":"2027-02-14T23:59:00Z","participations_count":845,"reward":"$10 000 USD","is_access_restricted":false}]}`)
	zEntries, _, err := ParseZindiAPI(zindiJSON)
	if err != nil || len(zEntries) != 1 || *zEntries[0].CompetitionMetrics.RegisteredUsers != 845 {
		t.Fatalf("ParseZindiAPI failed: %+v err=%v", zEntries, err)
	}

	// 8. Cups.online API v2
	cupsJSON := []byte(`{"results":[{"id":320,"name":"Всероссийская олимпиада ИИ 2027","slug":"vserosii_2027","registration_from":"2026-10-12T07:00:00+00:00","registration_till":"2027-10-05T07:00:00+00:00","registration_active":true,"round_set":[{"name":"Этап 1","finish_date":"2027-11-01T00:00:00Z"}]}]}`)
	cupsEntries, _, err := ParseCupsAPI(cupsJSON)
	if err != nil || len(cupsEntries) != 1 || cupsEntries[0].URL != "https://cups.online/ru/contests/vserosii_2027" || *cupsEntries[0].Deadline != "2027-10-05" {
		t.Fatalf("ParseCupsAPI failed: %+v err=%v", cupsEntries, err)
	}

	// 9. Lotva OpenAPI schema (hackathons.lotva.ru)
	lotvaJSON := []byte(`[
		{"id":42,"name":"ННГУ AI Hackathon 2027","url":"https://hackathons.lotva.ru/hackathons/42","description":"Студенческий ИИ хакатон","dateStart":"2027-02-10","dateEnd":"2027-02-12","registration_deadline":"2027-02-05","format":"online","participantCount":180,"prizes":["500 000 ₽"],"isActual":true},
		{"id":41,"name":"Старый хакатон","url":"https://hackathons.lotva.ru/hackathons/41","isActual":false}
	]`)
	lotvaEntries, _, err := ParseLotvaAPI(lotvaJSON)
	if err != nil || len(lotvaEntries) != 1 || *lotvaEntries[0].CompetitionMetrics.RegisteredUsers != 180 || *lotvaEntries[0].Deadline != "2027-02-05" {
		t.Fatalf("ParseLotvaAPI failed: %+v err=%v", lotvaEntries, err)
	}

	// 10. MLH Microdata
	mlhHTML := []byte(`<div itemtype="https://schema.org/Event"><h3 itemprop="name">Hack Canada 2027</h3><meta itemprop="url" content="https://hackcanada.org"><meta itemprop="startDate" content="2027-01-08T22:00:00Z"><meta itemprop="endDate" content="2027-01-10T22:00:00Z"><meta itemprop="eventAttendanceMode" content="https://schema.org/OnlineEventAttendanceMode"><meta itemprop="addressCountry" content="CA"></div>`)
	mlhEntries, _, err := ParseMLHMicrodata("https://www.mlh.com/seasons/2027/events", mlhHTML, "text/html")
	if err != nil || len(mlhEntries) != 1 || mlhEntries[0].Format != "online" || *mlhEntries[0].StartDate != "2027-01-08" {
		t.Fatalf("ParseMLHMicrodata failed: %+v err=%v", mlhEntries, err)
	}

	// 11. Hacklist Sitemap XML
	smXML := []byte(`<?xml version="1.0" encoding="UTF-8"?><urlset><url><loc>https://hacklist.ru/itevents/geymton-datsescape/</loc><lastmod>2026-12-08T15:38:39Z</lastmod></url><url><loc>https://hacklist.ru/about/</loc></url></urlset>`)
	smEntries, _, err := ParseSitemapXML("hacklist_sitemap", smXML)
	if err != nil || len(smEntries) != 1 || smEntries[0].SourceSlug != "geymton-datsescape" {
		t.Fatalf("ParseSitemapXML failed: %+v err=%v", smEntries, err)
	}
}

func TestParseR05TelegramAndVKAll10RegressionFixtures(t *testing.T) {
	// Fixtures 1, 2, 3, 4, 7, 8, 9 combined into realistic Telegram HTML:
	tgHTML := []byte(`
		<!-- Fixture 2: service_message & empty grouped shell MUST be skipped -->
		<div class="tgme_widget_message service_message" data-post="hackathons/1"><div class="tgme_widget_message_text">Хакатон канал создан</div></div>
		<div class="tgme_widget_message tgme_widget_message_grouped" data-post="hackathons/2"></div>

		<!-- Fixture 1 & 4 & 7: alias @hackathonlist -> canonical hackathons/960, percent-encoded IDN, controller.bot filtered, inline button .ics -->
		<div class="tgme_widget_message" data-post="hackathons/960">
			<div class="tgme_widget_message_text">CTF Лига ЦТФ 2027!<br>Регистрация открыта по <a href="https://%d0%bb%d0%b8%d0%b3%d0%b0%d1%86%d1%82%d1%84.%d1%80%d1%83%d1%81/?utm_source=tg">ссылке</a></div>
			<a class="tgme_widget_message_link_preview" href="https://media.controller.bot/preview/123"><div class="link_preview_title">Media</div></a>
			<a class="tgme_widget_message_inline_button" href="https://cal.russianhackers.org/134.ics">Добавить дедлайн</a>
			<a class="tgme_widget_message_inline_button" href="https://t.me/RH_hello_bot">Регистрация в боте</a>
			<span class="tgme_widget_message_views">4.22K</span>
			<time datetime="2026-12-07T10:00:00+00:00"></time>
		</div>

		<!-- Fixture 8a: Real hackathon WITH erid= MUST be ACCEPTED (erid stripped from URL) -->
		<div class="tgme_widget_message" data-post="hackathonsrus/1642">
			<div class="tgme_widget_message_text">PostCode Challenge 2.0 — хакатон с призовым фондом 1.8 млн ₽! Регистрация открыта: <a href="https://postcodechallenge.innopolis.university/?erid=2W5zFGrtV8N&utm_source=tg">Подать заявку</a> #реклама erid: 2W5zFGrtV8N</div>
			<span class="tgme_widget_message_views">842</span>
			<time datetime="2026-12-06T12:00:00+00:00"></time>
		</div>

		<!-- Fixture 8b: Commercial ad spam (GPTunnel) MUST be DROPPED -->
		<div class="tgme_widget_message" data-post="hackathons/961">
			<div class="tgme_widget_message_text">GPTunnel — промокод HACK20 скидка 20% на нейросети для хакатонов! #реклама erid: ABC123</div>
			<time datetime="2026-12-06T13:00:00+00:00"></time>
		</div>

		<!-- Fixture 9a-d: Emoji-digit recap, bronze recap, #Марафон_проектов, webinar MUST be DROPPED -->
		<div class="tgme_widget_message" data-post="fcs_hse/6181"><div class="tgme_widget_message_text">Команда ФКН заняла 1️⃣ место на хакатоне по AI!</div></div>
		<div class="tgme_widget_message" data-post="rtumirea_official/26880"><div class="tgme_widget_message_text">Команда МИРЭА завоевала бронзу на хакатоне</div></div>
		<div class="tgme_widget_message" data-post="leaders_hack/1094"><div class="tgme_widget_message_text">Хакатон #Марафон_проектов финалистов ЛЦТ</div></div>
		<div class="tgme_widget_message" data-post="codenrock/1607"><div class="tgme_widget_message_text">Приглашаем на открытый вебинар Хакатоны 2027</div></div>

		<!-- Fixture 9e: NEW_STAGE_OVERRIDE MUST be ACCEPTED -->
		<div class="tgme_widget_message" data-post="hackathonsrus/1650">
			<div class="tgme_widget_message_text">21 ноября прошёл раунд 1 хакатона, подвели итоги первого этапа, но регистрация на раунд 2 открыта до 20 декабря! <a href="https://codenrock.com/contests/round2">Участвовать</a></div>
			<time datetime="2026-12-05T10:00:00+00:00"></time>
		</div>
	`)

	entries, _, err := ParseTelegramV2(tgHTML, "text/html; charset=utf-8", TelegramOptions{StrictAd: true})
	if err != nil {
		t.Fatalf("ParseTelegramV2 error: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected exactly 3 accepted posts (960, 1642, 1650), got %d: %+v", len(entries), entries)
	}

	// Check Fixture 1/3/4/7 on entry 0 (hackathons/960)
	e0 := entries[0]
	if e0.URL != "https://t.me/hackathons/960" || e0.CanonicalChannel != "hackathons" {
		t.Fatalf("canonicalization failed: %+v", e0)
	}
	if e0.ViewsPrecision != "rounded_display" || e0.Views == nil || *e0.Views != 4220 {
		t.Fatalf("views precision failed: %+v", e0)
	}
	if e0.ICSMetadata == nil || e0.ICSMetadata.SourceURL != "https://cal.russianhackers.org/134.ics" {
		t.Fatalf("expected .ics inline button extracted: %+v", e0.ICSMetadata)
	}
	if len(e0.RegistrationBots) != 1 || e0.RegistrationBots[0] != "https://t.me/RH_hello_bot" {
		t.Fatalf("expected separate registration bot: %+v", e0.RegistrationBots)
	}
	if len(e0.RegistrationURLs) == 0 || !strings.Contains(e0.RegistrationURLs[0], "xn--80afol2bmm.xn--p1acf") {
		t.Fatalf("expected percent-encoded IDN normalized to punycode: %+v", e0.RegistrationURLs)
	}
	for _, l := range e0.OutboundLinks {
		if strings.Contains(l, "controller.bot") {
			t.Fatalf("controller.bot media link leaked into outbound links: %+v", e0.OutboundLinks)
		}
	}

	// Check Fixture 8a on entry 1 (hackathonsrus/1642): erid stripped, exact views
	e1 := entries[1]
	if e1.ViewsPrecision != "exact" || e1.Views == nil || *e1.Views != 842 {
		t.Fatalf("exact views parsing failed: %+v", e1)
	}
	if len(e1.RegistrationURLs) != 1 || strings.Contains(e1.RegistrationURLs[0], "erid=") {
		t.Fatalf("expected erid stripped from canonical reg URL: %+v", e1.RegistrationURLs)
	}

	// Check Fixture 9e (NEW_STAGE_OVERRIDE) on entry 2
	if entries[2].URL != "https://t.me/hackathonsrus/1650" {
		t.Fatalf("NEW_STAGE_OVERRIDE entry missing: %+v", entries[2])
	}

	// Fixture 3b: RFC 5545 .ics parser
	ics := []byte("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Дедлайн регистрации: Codegeist 2026\r\nDTSTART;VALUE=DATE:20261222\r\nURL:https://codegeist2026.devpost.com/?utm_source=rh\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
	meta := ParseICS(ics, "https://cal.russianhackers.org/134.ics")
	if meta == nil || meta.DTStart != "2026-12-22" || meta.EventURL != "https://codegeist2026.devpost.com/" {
		t.Fatalf("ParseICS failed: %+v", meta)
	}

	// Fixture 6: VK away.vk.ru interstitial HTML extraction
	awayHTML := []byte(`<html><body><a href="https://coderun.yandex.ru/seasons/2026-winter?a=1&amp;b=2">Continue</a></body></html>`)
	if got := ExtractAwayVKURL(awayHTML); got != "https://coderun.yandex.ru/seasons/2026-winter?a=1&b=2" {
		t.Fatalf("ExtractAwayVKURL failed: got %q", got)
	}

	// Fixture 10: Digest Explosion (1 post -> multiple child events with individual deadlines & URLs)
	digestHTML := []byte(`
		<div class="tgme_widget_message" data-post="RussianHackers_Channel/1944">
			<div class="tgme_widget_message_text">Дедлайны ближайших хакатонов:<br>🔸 до 15.12 — AI Hack 1 https://hack1.devpost.com/<br>🔸 до 22.12 — Codegeist 2026 https://codegeist2026.devpost.com/<br>🔸 до 10.01 — DoraHacks Web3 https://dorahacks.io/hackathon/ai2027</div>
			<time datetime="2026-12-08T09:00:00Z"></time>
		</div>
	`)
	digEntries, _, err := ParseTelegramV2(digestHTML, "text/html", TelegramOptions{DigestExplode: true})
	if err != nil || len(digEntries) != 3 {
		t.Fatalf("Digest Explosion failed: got %d err=%v entries=%+v", len(digEntries), err, digEntries)
	}
	if !digEntries[2].IsDigestChild || digEntries[2].ParentPostURL != "https://t.me/RussianHackers_Channel/1944" || *digEntries[2].Deadline != "2027-01-10" {
		t.Fatalf("unexpected digest child year rollover: %+v", digEntries[2])
	}

	// VK Keyless SSR apiPrefetchCache parser
	vkHTML := []byte(`<html><script>window.cur = Object.assign({}, {"apiPrefetchCache":[{"method":"groups.getById","response":{"groups":[{"id":205349947,"name":"Хакатоны.рус"}]}},{"method":"wall.get","response":{"items":[{"id":3525,"owner_id":-205349947,"date":1796688000,"text":"Открыта регистрация на зимний хакатон! [https://codenrock.com/contests/winter|Регистрация]","views":{"count":1520}}]}}]});</script></html>`)
	vkEntries, _, err := ParseVKSSR(vkHTML, "hackathonsrus")
	if err != nil || len(vkEntries) != 1 || vkEntries[0].URL != "https://vk.com/wall-205349947_3525" || *vkEntries[0].Views != 1520 || len(vkEntries[0].RegistrationURLs) != 1 {
		t.Fatalf("ParseVKSSR failed: %+v err=%v", vkEntries, err)
	}
}

func TestParseDetailWindows1251AndJSONLDAndMetaRefresh(t *testing.T) {
	utf8HTML := `<html><head>
		<meta name="description" content="Призовой фонд 1 000 000 руб.">
		<script type="application/ld+json">{"@context":"https://schema.org","@type":"Event","name":"Хакатон МИФИ 2027","startDate":"2027-02-01","url":"https://mephi.ru/reg"}</script>
		<script id="__NEXT_DATA__" type="application/json">{"props":{}}</script>
	</head><body><main><h1>Хакатон МИФИ 2027</h1><p>Регистрация до 25 января 2027, призовой фонд 1 000 000 руб.</p><a href="https://mephi.ru/reg">Подать заявку</a></main></body></html>`

	win1251Bytes, err := charmap.Windows1251.NewEncoder().Bytes([]byte(utf8HTML))
	if err != nil {
		t.Fatalf("encode win1251: %v", err)
	}
	det, jldCount, err := ParseDetail("https://mephi.ru/event", win1251Bytes, "text/html; charset=windows-1251")
	if err != nil {
		t.Fatalf("ParseDetail failed: %v", err)
	}
	if jldCount != 1 || len(det.JSONLDEvents) != 1 {
		t.Fatalf("expected 1 JSON-LD Event extracted before script strip, got count=%d events=%+v", jldCount, det.JSONLDEvents)
	}
	if det.Title != "Хакатон МИФИ 2027" || len(det.EmbeddedStateKeys) != 1 || det.EmbeddedStateKeys[0] != "__NEXT_DATA__" {
		t.Fatalf("unexpected win1251 detail payload: %+v", det)
	}

	// Meta refresh extraction (rosatom.ru pattern)
	refreshHTML := []byte(`<html><head><meta http-equiv="REFRESH" content="0;URL=/index.html"></head><body></body></html>`)
	detRef, _, err := ParseDetail("https://rosatom.ru/", refreshHTML, "text/html")
	if err != nil || detRef.MetaRefreshURL != "https://rosatom.ru/index.html" {
		t.Fatalf("expected MetaRefreshURL https://rosatom.ru/index.html, got %+v err=%v", detRef, err)
	}

	// RSS Atom test
	atomXML := []byte(`<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Test</title><entry><title>CTF Кубок 2027</title><link href="https://ctf.example/2027?utm_medium=feed"/><updated>2026-12-08T00:00:00Z</updated><summary>Регистрация команд открыта</summary></entry></feed>`)
	rssEntries, _, err := ParseRSS(atomXML)
	if err != nil || len(rssEntries) != 1 || rssEntries[0].URL != "https://ctf.example/2027" {
		t.Fatalf("ParseRSS Atom failed: %+v err=%v", rssEntries, err)
	}
	_ = bytes.NewReader
}

func TestExtractTelegramMinMsgID(t *testing.T) {
	html := []byte(`<div class="tgme_widget_message" data-post="fcs_hse/4502"></div><div class="tgme_widget_message" data-post="fcs_hse/4481"></div><div class="tgme_widget_message" data-post="fcs_hse/4490"></div>`)
	if got := ExtractTelegramMinMsgID(html); got != 4481 {
		t.Fatalf("expected min msg id 4481, got %d", got)
	}
	if got := ExtractTelegramMinMsgID([]byte(`<html>no posts</html>`)); got != 0 {
		t.Fatalf("expected 0 for empty html, got %d", got)
	}
}

func TestTelegramForecastPromoNoiseAndBulletTitle(t *testing.T) {
	raw := []byte(`
		<div class="tgme_widget_message" data-post="ctfnews/1733">
			<div class="tgme_widget_message_text">Трогайте траву. Прогнозы проверим через год<br>На вопрос о будущем CTF нам предсказали и похороны, и новые форматы. Публикуем прогнозы CTF-сообщества на 2027 год.</div>
			<time datetime="2026-12-26T10:00:00Z"></time>
		</div>
		<div class="tgme_widget_message" data-post="codenrock/1627">
			<div class="tgme_widget_message_text">У нас появился ИИ-помощник для участников хакатонов!<br>Мы подключили к чатам хакатонов ИИ-помощника.</div>
			<time datetime="2026-12-25T10:00:00Z"></time>
		</div>
		<div class="tgme_widget_message" data-post="changellenge/9433">
			<div class="tgme_widget_message_text">Подписывайтесь на канал:<br>- анонсы хакатонов, олимпиад, ИТ-фестивалей</div>
			<time datetime="2026-12-25T10:00:00Z"></time>
		</div>
		<div class="tgme_widget_message" data-post="fcs_hse/6253">
			<div class="tgme_widget_message_text">Смешиваем хакатон и спортивное программирование<br>Команды двое суток создавали ИИ-агентов для поиска контртестов.</div>
			<time datetime="2026-12-23T10:00:00Z"></time>
		</div>
		<div class="tgme_widget_message" data-post="RussianHackers_Channel/1951">
			<div class="tgme_widget_message_text">Syntax Hacks 2026<br>• Описание: Онлайн-хакатон со свободной темой: месяц на проект.<br>• Призы: $9 420<br>• Регистрация: <a href="https://syntax-hacks-2026.devpost.com/">Devpost</a></div>
			<time datetime="2026-12-24T10:00:00Z"></time>
		</div>
	`)
	entries, _, err := ParseTelegramV2(raw, "text/html", TelegramOptions{})
	if err != nil {
		t.Fatalf("ParseTelegramV2 failed: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected only 1 real hackathon post (1951), got %d: %+v", len(entries), entries)
	}
	if entries[0].URL != "https://t.me/RussianHackers_Channel/1951" {
		t.Fatalf("unexpected surviving URL: %s", entries[0].URL)
	}
	if entries[0].Title != "Syntax Hacks 2026" {
		t.Fatalf("expected clean first-line title 'Syntax Hacks 2026', got %q", entries[0].Title)
	}
}
