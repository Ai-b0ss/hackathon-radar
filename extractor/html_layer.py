"""Stage 1 & 2 HTML extraction: lxml structured layer (JSON-LD/OG/Microdata/__NEXT_DATA__/TG) + trafilatura + SPA fallback."""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from .normalize import decode_html_bytes, norm_whitespace, normalize_typography, strip_boilerplate

try:
    import lxml.html as lhtml
    HAS_LXML = True
except ImportError:
    lhtml = None
    HAS_LXML = False

try:
    import trafilatura
    HAS_TRAFILATURA = True
except ImportError:
    trafilatura = None
    HAS_TRAFILATURA = False

ISO_DATE_RE = re.compile(r"(?<!\d)(20\d{2}-\d{2}-\d{2})(?!\d)")
CTA_ANCHOR_RE = re.compile(
    r"регистрир|регистрац|подать\s+заяв|участвова|принять\s+участие|записаться|"
    r"личный\s+кабинет|register|apply|sign\s*up|join|перейти\s+на\s+сайт|сайт\s+хакатона",
    re.I,
)
REG_DOMAIN_HINT_RE = re.compile(
    r"(?:forms\.gle|docs\.google\.com/forms|forms\.yandex\.ru|timepad\.ru|leader-id\.ru/events/\d|"
    r"codenrock\.com/contests/|itmo\.events|dorahacks\.io|t\.me/[A-Za-z0-9_]*bot\b|"
    r"sber\.ru/it_meetup/|sberbank\.com/.{0,40}forms/|vk\.cc/|yandex\.ru/forms|academrosta)",
    re.I,
)


def _extract_iso_date(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    m = ISO_DATE_RE.search(val.strip())
    return m.group(1) if m else None


def _iter_jsonld_objects(obj: Any):
    """Recursively yield dict nodes across JSON-LD lists and @graph containers."""
    if isinstance(obj, dict):
        yield obj
        g = obj.get("@graph")
        if g is not None:
            yield from _iter_jsonld_objects(g)
        for v in obj.values():
            if isinstance(v, (dict, list)):
                yield from _iter_jsonld_objects(v)
    elif isinstance(obj, list):
        for elem in obj:
            yield from _iter_jsonld_objects(elem)


def _walk_hydration(obj: Any, out: dict[str, Any], depth: int = 0) -> None:
    """Inspect __NEXT_DATA__ / __NUXT__ JSON payloads for structured event fields."""
    if depth > 7:
        return
    if isinstance(obj, dict):
        # ict.moscow / sber / vk education patterns
        if obj.get("isFinish") is True:
            out["is_finished"] = True
        for k in ("startDate", "StartDate", "dateStart", "start"):
            if k in obj and not out.get("event_start"):
                d = _extract_iso_date(obj[k])
                if d:
                    out["event_start"] = d
                    out["hydration_date_source"] = "__NEXT_DATA__"
        for k in ("endDate", "EndDate", "dateEnd", "end"):
            if k in obj and not out.get("event_end"):
                d = _extract_iso_date(obj[k])
                if d:
                    out["event_end"] = d
        for k in ("registrationEndDate", "regEndDate", "deadline", "registrationDeadline"):
            if k in obj and not out.get("registration_deadline"):
                d = _extract_iso_date(obj[k])
                if d:
                    out["registration_deadline"] = d
        for k in ("datePublished", "publishedAt", "publishDate", "date"):
            if k in obj and not out.get("published_date"):
                d = _extract_iso_date(obj[k])
                if d:
                    out["published_date"] = d
                    out["published_source"] = "__NEXT_DATA__"
        if "isOnline" in obj and isinstance(obj["isOnline"], bool) and not out.get("format_hint"):
            out["format_hint"] = "online" if obj["isOnline"] else "offline"
        for k in ("registrationUrl", "registerUrl", "Url", "url"):
            val = obj.get(k)
            if isinstance(val, str) and val.startswith(("http://", "https://")):
                if REG_DOMAIN_HINT_RE.search(val) or k in ("registrationUrl", "registerUrl"):
                    out.setdefault("hydration_links", []).append(val)
        for v in obj.values():
            if isinstance(v, (dict, list)):
                _walk_hydration(v, out, depth + 1)
    elif isinstance(obj, list) and len(obj) <= 40:
        for item in obj:
            if isinstance(item, (dict, list)):
                _walk_hydration(item, out, depth + 1)


def _extract_telegram_post(tree: Any, url: str) -> dict[str, Any]:
    """Isolate a single Telegram post strictly by div[@data-post] (never mix channel feed)."""
    p = urlsplit(url)
    m = re.match(r"^/(?:s/)?([^/?]+/\d+)", p.path or "")
    post_id = m.group(1) if m else None
    post_nodes = []
    if post_id:
        # Case-insensitive fallback on channel name
        post_nodes = tree.xpath(f'//div[@data-post="{post_id}"]')
        if not post_nodes:
            pid_low = post_id.lower()
            for div in tree.xpath("//div[@data-post]"):
                if (div.get("data-post") or "").lower() == pid_low:
                    post_nodes = [div]
                    break
    if not post_nodes:
        # Single-post embed page (?embed=1)
        post_nodes = tree.xpath('//div[contains(@class, "tgme_widget_message")][1]')

    if not post_nodes:
        return {"body_text": "", "published_date": None, "published_source": None, "dom_links": []}

    node = post_nodes[0]
    msg_nodes = node.xpath('.//*[contains(@class, "tgme_widget_message_text")]')
    target = msg_nodes[0] if msg_nodes else node

    # Preserve links inside the isolated Telegram message
    dom_links: list[tuple[str, str]] = []
    for a in target.xpath(".//a[@href]"):
        href = (a.get("href") or "").strip()
        if href.startswith(("http://", "https://")):
            dom_links.append((norm_whitespace(" ".join(a.itertext())), href))

    body_text = norm_whitespace(" ".join(target.itertext()))
    pub_date = None
    pub_src = None
    times = node.xpath(".//time[@datetime]")
    if times:
        pub_date = _extract_iso_date(times[0].get("datetime") or "")
        if pub_date:
            pub_src = "telegram_time"

    return {
        "body_text": body_text,
        "published_date": pub_date,
        "published_source": pub_src,
        "dom_links": dom_links,
    }


def extract_from_html(
    html_raw: bytes | str,
    url: str,
    charset: str | None = None,
) -> dict[str, Any]:
    """Hybrid H6 HTML extractor: lxml structural metadata + TG isolation + trafilatura + SPA fallback."""
    html_str = decode_html_bytes(html_raw, charset_hint=charset)
    result: dict[str, Any] = {
        "title": None,
        "body_text": "",
        "og_description": None,
        "published_date": None,
        "published_source": None,
        "event_start": None,
        "event_end": None,
        "registration_deadline": None,
        "format_hint": None,
        "is_finished": False,
        "jsonld_links": [],
        "hydration_links": [],
        "dom_links": [],
        "structured_sources": [],
    }
    if not html_str or not html_str.strip():
        return result

    host = (urlsplit(url).hostname or "").lower().removeprefix("www.")
    is_telegram = host in ("t.me", "telegram.me", "telegram.dog")

    if not HAS_LXML:
        # Pure-stdlib minimal fallback
        text_only = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html_str, flags=re.I | re.S)
        text_only = re.sub(r"<[^>]+>", " ", text_only)
        result["body_text"] = strip_boilerplate(normalize_typography(norm_whitespace(text_only)))[:8000]
        return result

    try:
        tree = lhtml.fromstring(html_str)
    except Exception:
        return result

    # 1. Telegram strict post isolation (skip trafilatura entirely!)
    if is_telegram:
        tg = _extract_telegram_post(tree, url)
        result["body_text"] = strip_boilerplate(normalize_typography(tg["body_text"]))
        result["published_date"] = tg["published_date"]
        result["published_source"] = tg["published_source"]
        result["dom_links"] = tg["dom_links"]
        if tg["published_source"]:
            result["structured_sources"].append("telegram_xpath")
        return result

    # 2. JSON-LD (schema.org Event & Article/NewsArticle)
    for script in tree.xpath('//script[@type="application/ld+json"]'):
        raw_json = (script.text or "").strip()
        if not raw_json:
            continue
        try:
            payload = json.loads(raw_json)
        except Exception:
            continue
        for node in _iter_jsonld_objects(payload):
            raw_type = node.get("@type")
            types = raw_type if isinstance(raw_type, list) else ([raw_type] if raw_type else [])
            types_low = [str(t).lower() for t in types]

            if any("event" in t for t in types_low):
                result["structured_sources"].append("jsonld:Event")
                if node.get("name") and not result["title"]:
                    result["title"] = normalize_typography(str(node["name"]))
                sd = _extract_iso_date(node.get("startDate"))
                ed = _extract_iso_date(node.get("endDate"))
                if sd and not result["event_start"]:
                    result["event_start"] = sd
                if ed and not result["event_end"]:
                    result["event_end"] = ed
                elif sd and not result["event_end"]:
                    result["event_end"] = sd
                att = str(node.get("eventAttendanceMode") or "").lower()
                if "mixed" in att:
                    result["format_hint"] = "hybrid"
                elif "online" in att:
                    result["format_hint"] = "online"
                elif "offline" in att:
                    result["format_hint"] = "offline"
                ev_status = str(node.get("eventStatus") or "").lower()
                if "cancelled" in ev_status or "postponed" in ev_status:
                    result["is_finished"] = True
                # Hidden registration links from location.url, offers.url, url
                loc = node.get("location")
                if isinstance(loc, dict) and isinstance(loc.get("url"), str):
                    result["jsonld_links"].append(urljoin(url, loc["url"]))
                offers = node.get("offers")
                if isinstance(offers, dict) and isinstance(offers.get("url"), str):
                    result["jsonld_links"].append(urljoin(url, offers["url"]))
                elif isinstance(offers, list):
                    for off in offers:
                        if isinstance(off, dict) and isinstance(off.get("url"), str):
                            result["jsonld_links"].append(urljoin(url, off["url"]))
                if isinstance(node.get("url"), str):
                    ext_u = urljoin(url, node["url"])
                    if ext_u.rstrip("/") != url.rstrip("/"):
                        result["jsonld_links"].append(ext_u)

            if any(t in ("article", "newsarticle", "blogposting", "webpage") for t in types_low):
                dp = _extract_iso_date(node.get("datePublished"))
                if dp and not result["published_date"]:
                    result["published_date"] = dp
                    result["published_source"] = "jsonld:Article"
                    result["structured_sources"].append("jsonld:Article")

    # 3. Hydration JSON (__NEXT_DATA__ and __NUXT__)
    for script in tree.xpath('//script[@id="__NEXT_DATA__"]'):
        raw_next = (script.text or "").strip()
        if not raw_next:
            continue
        try:
            next_data = json.loads(raw_next)
            page_props = next_data.get("props", {}).get("pageProps", next_data)
            _walk_hydration(page_props, result)
            result["structured_sources"].append("__NEXT_DATA__")
        except Exception:
            pass

    for script in tree.xpath('//script[contains(text(), "__NUXT__")]'):
        raw_nuxt = script.text or ""
        m_fin = re.search(r"isFinish\s*:\s*true", raw_nuxt, re.I)
        if m_fin:
            result["is_finished"] = True
        if "isOnline:true" in raw_nuxt.replace(" ", ""):
            result["format_hint"] = result["format_hint"] or "online"

    # 4. OpenGraph & Microdata & <time datetime>
    og_title = None
    og_desc = None
    for meta in tree.xpath("//meta[@property or @name or @itemprop]"):
        prop = (meta.get("property") or meta.get("name") or meta.get("itemprop") or "").strip().lower()
        content = (meta.get("content") or "").strip()
        if not content:
            continue
        if prop == "og:title" and not og_title:
            og_title = normalize_typography(content)
        elif prop in ("og:description", "description") and not og_desc:
            og_desc = normalize_typography(content)
        elif prop in ("article:published_time", "og:published_time", "datepublished", "pubdate"):
            d = _extract_iso_date(content)
            if d and not result["published_date"]:
                result["published_date"] = d
                result["published_source"] = "og" if "og:" in prop or "article:" in prop else "microdata"
                result["structured_sources"].append(result["published_source"])

    if not result["published_date"]:
        for el in tree.xpath('//*[@itemprop="datePublished"]'):
            d = _extract_iso_date(el.get("datetime") or el.get("content") or " ".join(el.itertext()))
            if d:
                result["published_date"] = d
                result["published_source"] = "microdata"
                result["structured_sources"].append("microdata")
                break

    if not result["published_date"]:
        # Single clean <time datetime> inside article/main
        for el in tree.xpath("//article//time[@datetime] | //main//time[@datetime]"):
            d = _extract_iso_date(el.get("datetime") or "")
            if d:
                result["published_date"] = d
                result["published_source"] = "html_time"
                break

    if og_desc:
        result["og_description"] = og_desc
        result["structured_sources"].append("og")

    # Clean copy of DOM for CTA links & lxml fallback text
    try:
        clean_tree = lhtml.fromstring(html_str)
    except Exception:
        clean_tree = tree

    h1_nodes = clean_tree.xpath("//h1")
    h1_txt = norm_whitespace(" ".join(h1_nodes[0].itertext())) if h1_nodes else ""
    if not result["title"]:
        result["title"] = normalize_typography(h1_txt or og_title or "")
        if not result["title"]:
            t_nodes = clean_tree.xpath("//title")
            if t_nodes:
                result["title"] = normalize_typography(norm_whitespace(" ".join(t_nodes[0].itertext())))

    # Remove noise chrome before collecting CTA links & clean DOM text
    for bad in clean_tree.xpath("//script|//style|//noscript|//svg|//nav|//footer|//header|//aside|//iframe"):
        parent = bad.getparent()
        if parent is not None:
            parent.remove(bad)

    roots = clean_tree.xpath("//article | //main")
    root_el = roots[0] if roots else (clean_tree.find(".//body") if clean_tree.find(".//body") is not None else clean_tree)

    dom_links: list[tuple[str, str]] = []
    if root_el is not None:
        for a in root_el.xpath(".//a[@href]"):
            href = (a.get("href") or "").strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            abs_href = urljoin(url, href)
            anchor_txt = norm_whitespace(" ".join(a.itertext()))
            if CTA_ANCHOR_RE.search(anchor_txt) or REG_DOMAIN_HINT_RE.search(abs_href):
                dom_links.append((anchor_txt, abs_href))
    result["dom_links"] = dom_links

    lxml_text = norm_whitespace(" ".join(root_el.itertext())) if root_el is not None else ""

    # Stage 2: trafilatura(favor_recall=True, include_tables=True) + SPA fallback
    traf_text = ""
    if HAS_TRAFILATURA:
        try:
            extracted = trafilatura.extract(
                html_str,
                url=url,
                favor_recall=True,
                include_tables=True,
                include_comments=False,
            )
            if extracted:
                traf_text = norm_whitespace(extracted)
        except Exception:
            traf_text = ""

    # SPA fallback rule from R07 §5.3 Stage 2
    if len(traf_text) < 500 and len(lxml_text) > 2.5 * len(traf_text):
        body_text = lxml_text[:8000]
    else:
        body_text = (traf_text or lxml_text)[:8000]

    body_text = strip_boilerplate(normalize_typography(body_text))

    # Prepend unique og:description (critical for challenge.mgimo.ai where deadline is in OG)
    if og_desc and len(og_desc) >= 30:
        clean_og = strip_boilerplate(og_desc)
        if clean_og[:45].lower() not in body_text[:400].lower():
            body_text = f"{clean_og}\n{body_text}".strip()

    result["body_text"] = body_text[:8500]
    result["structured_sources"] = list(dict.fromkeys(result["structured_sources"]))
    return result
