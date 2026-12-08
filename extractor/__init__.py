"""Unified R07 entity extraction facade (`extract_event` & `enrich_from_registration_page`)."""
from __future__ import annotations

import datetime as dt
from typing import Iterable

from url_canon import clean_display_url, unwrap_redirect

from .entities import (
    extract_cities,
    extract_eligibility,
    extract_format,
    extract_stack_and_organizers,
    extract_team_and_duration,
)
from .html_layer import extract_from_html
from .links import extract_registration_links
from .normalize import (
    norm_whitespace,
    normalize_typography,
    repair_homoglyphs,
    strip_boilerplate,
    to_nlp_text,
)
from .prizes import extract_prizes
from .schema import ExtractedEvent, ProvenanceField
from .temporal import extract_temporal_and_lifecycle

__all__ = [
    "ExtractedEvent",
    "ProvenanceField",
    "extract_event",
    "enrich_from_registration_page",
    "extract_from_html",
]


def _parse_iso_opt(val: str | dt.date | None) -> dt.date | None:
    if isinstance(val, dt.date):
        return val
    if not val or not isinstance(val, str):
        return None
    try:
        return dt.date.fromisoformat(val.strip()[:10])
    except ValueError:
        return None


def extract_event(
    url: str,
    title: str = "",
    text: str = "",
    *,
    html_raw: bytes | str | None = None,
    published: str | dt.date | None = None,
    published_source: str | None = None,
    today: dt.date | None = None,
    charset: str | None = None,
    extra_reg_links: Iterable[str] = (),
) -> ExtractedEvent:
    """Run the complete 5-stage R07 extraction pipeline on HTML and/or Markdown/text."""
    ref_today = today or dt.date.today()
    raw_unwrapped_url = unwrap_redirect(url or "") or (url or "")
    canon_url = clean_display_url(url or "")

    html_meta = extract_from_html(html_raw, url, charset=charset) if html_raw else {}

    best_title = title or html_meta.get("title") or ""
    best_title = repair_homoglyphs(normalize_typography(best_title)).strip()[:220]

    # Combine provided text (e.g., context / Keenable markdown) + HTML body
    parts = []
    if text:
        parts.append(strip_boilerplate(normalize_typography(text)))
    if html_meta.get("body_text"):
        body_part = html_meta["body_text"]
        if not parts or body_part[:60].lower() not in parts[0][:400].lower():
            parts.append(body_part)
    raw_clean_text = "\n".join(p for p in parts if p).strip()
    nlp_text = repair_homoglyphs(to_nlp_text(raw_clean_text))

    # Published date preference: structured HTML metadata > passed published date
    pub_iso = html_meta.get("published_date")
    pub_src = html_meta.get("published_source")
    if not pub_iso and published:
        p_dt = _parse_iso_opt(published)
        if p_dt:
            pub_iso = p_dt.isoformat()
            pub_src = published_source or "feed"
    pub_dt = _parse_iso_opt(pub_iso)

    full_nlp = f"{best_title}\n{nlp_text}".strip()

    # Stage 3B: Prizes & Entry Fee
    prize_info = extract_prizes(full_nlp)

    # Stage 3C: Format, Cities, Team/Duration, Eligibility, Stack & Organizers
    fmt = extract_format(full_nlp, format_hint=html_meta.get("format_hint"))
    cities = extract_cities(full_nlp)
    elig = extract_eligibility(full_nlp)
    team_dur = extract_team_and_duration(full_nlp)
    stack_org = extract_stack_and_organizers(full_nlp, url=canon_url)

    # Stage 3A: Dates & Lifecycle Automaton (pass raw unwrapped URL so slug dates like networkly DD-MM-YYYY survive!)
    temp = extract_temporal_and_lifecycle(
        nlp_text=nlp_text,
        title=best_title,
        url=raw_unwrapped_url or canon_url,
        published_date=pub_dt,
        today=ref_today,
        published_source=pub_src,
        structured_event_start=html_meta.get("event_start"),
        structured_event_end=html_meta.get("event_end"),
        structured_reg_deadline=html_meta.get("registration_deadline"),
        structured_is_finished=bool(html_meta.get("is_finished")),
        restricted_for_uni_students=bool(elig["restricted_for_uni_students"]),
        restriction_reasons=list(elig["restriction_reasons"]),
    )

    # Stage 3D: Hidden Registration Links
    reg_links = extract_registration_links(
        raw_clean_text=raw_clean_text,
        source_url=canon_url,
        jsonld_links=list(html_meta.get("jsonld_links") or []) + list(extra_reg_links),
        hydration_links=html_meta.get("hydration_links") or [],
        dom_links=html_meta.get("dom_links") or [],
        limit=3,
    )

    # Provenance map (R07 §5.2 + R11 quote verification)
    prov: dict[str, ProvenanceField] = {}
    if temp["registration_deadline"]:
        prov["registration_deadline"] = ProvenanceField(
            value=temp["registration_deadline"],
            source=temp["deadline_source"] or "text_regex",
            confidence=temp["deadline_confidence"],
            evidence=temp["deadline_evidence"][:140],
        )
    if temp["event_end"]:
        prov["event_end"] = ProvenanceField(
            value=temp["event_end"],
            source="jsonld:Event" if html_meta.get("event_end") else "text_regex",
            confidence=0.95 if html_meta.get("event_end") else 0.85,
            evidence=f"{temp['event_start']}..{temp['event_end']}",
        )
    if prize_info["prize_rub"] is not None:
        prov["prize_rub"] = ProvenanceField(
            value=prize_info["prize_rub"],
            source="text_regex",
            confidence=0.92,
            evidence=prize_info["evidence"][:140],
        )
    if pub_iso:
        prov["published_date"] = ProvenanceField(
            value=pub_iso,
            source=pub_src or "feed",
            confidence=0.95 if pub_src in ("jsonld:Article", "__NEXT_DATA__", "telegram_time") else 0.70,
        )

    # Compute extraction_quality in [0, 1] for Bayesian scoring (R07 §5.2)
    filled = sum([
        bool(temp["registration_deadline"] or temp["event_end"]),
        bool(prize_info["has_prize"]),
        bool(fmt != "unknown"),
        bool(stack_org["stack_tags"]),
        bool(reg_links),
        bool(pub_iso),
    ])
    extraction_quality = round(filled / 6.0, 3)

    return ExtractedEvent(
        url=url,
        canonical_url=canon_url,
        title=best_title,
        published_date=pub_iso,
        published_source=pub_src,
        registration_deadline=temp["registration_deadline"],
        deadline_confidence=temp["deadline_confidence"],
        event_start=temp["event_start"],
        event_end=temp["event_end"],
        timezone_hint=temp["timezone_hint"],
        leap_year_anomaly=temp["leap_year_anomaly"],
        lifecycle_state=temp["lifecycle_state"],
        lifecycle_reasons=temp["lifecycle_reasons"],
        prize_rub=prize_info["prize_rub"],
        prize_raw_amount=prize_info["prize_raw_amount"],
        prize_currency=prize_info["prize_currency"],
        prize_type=prize_info["prize_type"],
        has_prize=prize_info["has_prize"],
        prize_breakdown_rub=prize_info["prize_breakdown_rub"],
        entry_fee_rub=prize_info["entry_fee_rub"],
        is_paid_entry=prize_info["is_paid_entry"],
        format=fmt,
        cities=cities,
        team_min=team_dur["team_min"],
        team_max=team_dur["team_max"],
        solo_allowed=team_dur["solo_allowed"],
        duration_hours=team_dur["duration_hours"],
        audience=elig["audience"],
        age_min=elig["age_min"],
        age_max=elig["age_max"],
        restricted_for_uni_students=elig["restricted_for_uni_students"],
        restriction_reasons=elig["restriction_reasons"],
        stack_tags=stack_org["stack_tags"],
        languages=stack_org["languages"],
        organizer_brands=stack_org["organizer_brands"],
        is_university_event=stack_org["is_university_event"],
        registration_links=reg_links,
        provenance=prov,
        extraction_quality=extraction_quality,
        clean_excerpt=norm_whitespace(nlp_text)[:450],
    )


def enrich_from_registration_page(
    event: ExtractedEvent,
    reg_html: bytes | str,
    reg_url: str,
    today: dt.date,
    charset: str | None = None,
) -> ExtractedEvent:
    """Close R07 Bug #6: enrich ONLY empty fields from a fetched registration page.

    Never overwrites already-confirmed primary fields, EXCEPT explicitly closed registration banner.
    """
    reg_ev = extract_event(
        url=reg_url,
        html_raw=reg_html,
        today=today,
        charset=charset,
    )
    if reg_ev.lifecycle_state == "closed" and any(
        r in ("explicit_registration_closed", "structured_is_finished")
        for r in reg_ev.lifecycle_reasons
    ):
        event.lifecycle_state = "closed"
        event.lifecycle_reasons.append("reg_page_closed")
    if event.registration_deadline is None and reg_ev.registration_deadline is not None:
        event.registration_deadline = reg_ev.registration_deadline
        event.deadline_confidence = reg_ev.deadline_confidence
        event.provenance["registration_deadline"] = ProvenanceField(
            value=reg_ev.registration_deadline,
            source="reg_page",
            confidence=reg_ev.deadline_confidence,
            evidence=reg_ev.clean_excerpt[:140],
        )
        if reg_ev.registration_deadline < today.isoformat():
            event.lifecycle_state = "closed"
            event.lifecycle_reasons.append(f"reg_page_deadline_passed:{reg_ev.registration_deadline}")
    if event.event_end is None and reg_ev.event_end is not None:
        event.event_start = reg_ev.event_start
        event.event_end = reg_ev.event_end
    if event.prize_rub is None and reg_ev.prize_rub is not None:
        event.prize_rub = reg_ev.prize_rub
        event.prize_raw_amount = reg_ev.prize_raw_amount
        event.prize_currency = reg_ev.prize_currency
        event.prize_type = reg_ev.prize_type
        event.has_prize = True
        event.provenance["prize_rub"] = ProvenanceField(
            value=reg_ev.prize_rub,
            source="reg_page",
            confidence=0.90,
            evidence=reg_ev.clean_excerpt[:140],
        )
    elif not event.has_prize and reg_ev.has_prize:
        event.has_prize = True
        if event.prize_type == "none":
            event.prize_type = reg_ev.prize_type
    if event.format == "unknown" and reg_ev.format != "unknown":
        event.format = reg_ev.format
    if not event.cities and reg_ev.cities:
        event.cities = reg_ev.cities
    if reg_ev.restricted_for_uni_students and not event.restricted_for_uni_students:
        event.restricted_for_uni_students = True
        event.restriction_reasons = reg_ev.restriction_reasons
        if event.lifecycle_state in ("active", "review"):
            event.lifecycle_state = "restricted"
    return event
