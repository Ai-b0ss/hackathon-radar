"""Data contract for the R07 entity extraction pipeline (ExtractedEvent)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal, Optional

LifecycleState = Literal["active", "review", "closed", "old", "restricted", "not_competition"]
FormatType = Literal["online", "offline", "hybrid", "unknown"]
PrizeType = Literal[
    "cash", "grant_credits", "non_cash_goods", "career_offer", "trading_account", "mixed", "none"
]
AudienceType = Literal[
    "open",
    "students",
    "school_and_students",
    "school_only",
    "teachers_only",
    "professionals",
    "uni_scoped",
    "regional_only",
]


@dataclass
class ProvenanceField:
    value: Any
    source: str        # "jsonld:Event" | "__NEXT_DATA__" | "og" | "microdata" | "reg_page" | "text_regex" | "dateparser_fallback" | "url_slug"
    confidence: float  # 0.0 .. 1.0
    evidence: str = "" # short verbatim snippet <= 140 chars for audit and UI


@dataclass
class ExtractedEvent:
    # Identification & metadata
    url: str
    canonical_url: str
    title: str
    published_date: Optional[str] = None
    published_source: Optional[str] = None

    # 1. Temporal axis
    registration_deadline: Optional[str] = None  # ISO YYYY-MM-DD (explicit reg/submission deadline)
    deadline_confidence: float = 0.0
    event_start: Optional[str] = None
    event_end: Optional[str] = None
    timezone_hint: Optional[str] = None
    leap_year_anomaly: bool = False
    lifecycle_state: LifecycleState = "review"
    lifecycle_reasons: list[str] = field(default_factory=list)

    # 2. Prizes & fees
    prize_rub: Optional[int] = None
    prize_raw_amount: Optional[float] = None
    prize_currency: Optional[str] = None
    prize_type: PrizeType = "none"
    has_prize: bool = False
    prize_breakdown_rub: list[int] = field(default_factory=list)
    entry_fee_rub: Optional[int] = None
    is_paid_entry: bool = False

    # 3. Format & logistics
    format: FormatType = "unknown"
    cities: list[str] = field(default_factory=list)
    team_min: Optional[int] = None
    team_max: Optional[int] = None
    solo_allowed: Optional[bool] = None
    duration_hours: Optional[int] = None

    # 4. Eligibility & restrictions
    audience: AudienceType = "open"
    age_min: Optional[int] = None
    age_max: Optional[int] = None
    restricted_for_uni_students: bool = False
    restriction_reasons: list[str] = field(default_factory=list)

    # 5. Tech stack & organizers
    stack_tags: list[str] = field(default_factory=list)
    languages: list[str] = field(default_factory=list)
    organizer_brands: list[str] = field(default_factory=list)
    is_university_event: bool = False

    # 6. Registration links & extraction quality
    registration_links: list[str] = field(default_factory=list)
    provenance: dict[str, ProvenanceField] = field(default_factory=dict)
    extraction_quality: float = 0.0
    clean_excerpt: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d

    def legacy_state(self) -> str:
        """Map v2 lifecycle_state to legacy catalog state ('active' -> 'review')."""
        return "review" if self.lifecycle_state == "active" else self.lifecycle_state
