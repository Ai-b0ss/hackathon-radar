package parse

import (
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
)

// Route dispatches a fetched payload to the appropriate structured parser by Job.Kind.
func Route(job schema.Job, finalURL, contentType string, raw []byte) ([]schema.Entry, *schema.DetailPayload, int, error) {
	if job.Stage == "detail" || job.Stage == "reg_check" || job.Kind == "detail" || job.Kind == "reg_check" {
		det, jld, err := ParseDetail(finalURL, raw, contentType)
		return nil, det, jld, err
	}
	if job.Stage == "raw" || job.Kind == "raw" {
		return []schema.Entry{}, nil, 0, nil
	}

	switch job.Kind {
	case "google_news", "rss", "atom":
		e, j, err := ParseRSS(raw)
		return e, nil, j, err
	case "telegram":
		e, j, err := ParseTelegramV2(raw, contentType, TelegramOptions{
			DigestExplode: job.DigestExplode,
			StrictAd:      job.StrictAd,
			StrictRecap:   job.StrictRecap,
			AllowBotReg:   job.AllowBotReg,
			TagSchoolOnly: job.TagSchoolOnly,
		})
		return e, nil, j, err
	case "vk_ssr":
		e, j, err := ParseVKSSR(raw, job.ChannelHandle)
		return e, nil, j, err
	case "codenrock_api":
		e, j, err := ParseCodenrockAPI(raw)
		return e, nil, j, err
	case "leaderid_api":
		e, j, err := ParseLeaderIDAPI(raw)
		return e, nil, j, err
	case "ods_nextdata":
		e, j, err := ParseODSNextData(raw, contentType)
		return e, nil, j, err
	case "devpost_api":
		e, j, err := ParseDevpostAPI(raw)
		return e, nil, j, err
	case "kaggle_rpc":
		e, j, err := ParseKaggleRPC(raw)
		return e, nil, j, err
	case "ctftime_api":
		e, j, err := ParseCTFtimeAPI(raw)
		return e, nil, j, err
	case "zindi_api":
		e, j, err := ParseZindiAPI(raw)
		return e, nil, j, err
	case "cups_api":
		e, j, err := ParseCupsAPI(raw)
		return e, nil, j, err
	case "ict_nextdata":
		e, j, err := ParseICTNextData(raw, contentType)
		return e, nil, j, err
	case "taikai_graphql":
		e, j, err := ParseTaikaiGraphQL(raw)
		return e, nil, j, err
	case "lotva_api":
		e, j, err := ParseLotvaAPI(raw)
		return e, nil, j, err
	case "json":
		e, j, err := ParseGenericJSON(finalURL, raw)
		return e, nil, j, err
	case "mlh_microdata":
		e, j, err := ParseMLHMicrodata(finalURL, raw, contentType)
		return e, nil, j, err
	case "hacklist_sitemap", "ict_sitemap", "ods_sitemap", "sitemap":
		e, j, err := ParseSitemapXML(job.Kind, raw)
		return e, nil, j, err
	default:
		e, j, err := ParseHTMLListing(job.Kind, finalURL, raw, contentType)
		return e, nil, j, err
	}
}
