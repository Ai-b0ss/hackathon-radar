"""Stage 3B: Multi-currency prize, prize_type, breakdown, and entry_fee extractor (R07)."""
from __future__ import annotations

import os
import re
from typing import Any

# Configurable FX rates to RUB (R07 §5.3-3B defaults)
DEFAULT_FX_RATES: dict[str, float] = {
    "RUB": 1.0,
    "USD": float(os.getenv("RADAR_FX_USD", "95.0")),
    "EUR": float(os.getenv("RADAR_FX_EUR", "103.0")),
    "KZT": float(os.getenv("RADAR_FX_KZT", "0.19")),
    "BYN": float(os.getenv("RADAR_FX_BYN", "29.0")),
    "USDT": float(os.getenv("RADAR_FX_USDT", "95.0")),
    "INR": float(os.getenv("RADAR_FX_INR", "1.12")),
}

CLAUSE_SPLIT_RE = re.compile(r"(?:[.!?\n;]+|\s+\|\s+)")

PRIZE_STRONG_RE = re.compile(
    r"призов\w*\s+фонд|общ\w+\s+фонд|денежн\w*\s+(?:приз|наград|фонд|преми)|"
    r"разыгр[а-я]*|выигр[а-я]*|вознагражден|главн\w+\s+приз|приз\s+за\s+[123]|"
    r"\b(?:prize\s*pool|prizes?|bounty|awards?|grant\s*pool)\b|"
    r"за\s+(?:1|2|3|перв\w+|втор\w+|трет\w+)(?:-?е|-?ое)?\s+место|побор[а-я]+\s+за|"
    r"разделил[аи]?\s|забрал[аи]?\s+главный",
    re.I,
)

FEE_CUE_RE = re.compile(
    r"участие\s+от\s+\d|оргвзнос|взнос\s+(?:за\s+участие|участник)|"
    r"стоимость\s+(?:участия|билета)|платн\w+\s+(?:вход|участие)|"
    r"\b(?:entry\s*fee|registration\s*fee|ticket\s*(?:price|from))\b|"
    r"\d\s*(?:entry|ticket)\b",
    re.I,
)

NEG_MONEY_CLAUSE_RE = re.compile(
    r"зарплат|оклад|в\s+среднем.{0,35}получают|выпускник\w*.{0,25}получают|"
    r"привл[её]к[а-я]*|инвестиц\w+|раунд\w*\s+финанс|оборот\w*|выручк\w*|"
    r"капитализац|стоимость\s+обучен|штраф|вложени\w+|оценива\w+\s+в|"
    r"рынок\s+оценива|выход\s+на\s+\d",
    re.I,
)

AUDIENCE_AFTER_RE = re.compile(
    r"^\s*(?:\+\s*)?(?:пользовател|участник|студент|заявок|команд|человек|"
    r"подписчик|просмотр|клиент|жител|аудитори|специалист|разработчик|школьник)",
    re.I,
)

TRADING_ACCOUNT_RE = re.compile(
    r"покупательской\s+способности|биржев\w+\s+счет|проп-?трейдинг|маржинальн\w+\s+счет",
    re.I,
)

GRANT_CREDITS_RE = re.compile(
    r"облачн\w+\s+грант|грант\w*\s+на\s+облак|кредит\w*\s+на\s+облак|"
    r"вычислительн\w+\s+ресурс|\bin\s+[a-z0-9\s]{0,24}credits\b|cloud\s+credits|api\s+credits",
    re.I,
)

HIGH_VALUE_GADGETS_RE = re.compile(
    r"playstation\s*5|\bps5\b|macbook|iphone|ipad|kindle|keychron|jbl\s+flip|"
    r"sberboom|видеокарт|rtx\s*[45]0\d{2}|подарочн\w+\s+сертификат|годов\w+\s+подписк|"
    r"поездк\w+\s+на\s+космодром|сертификат\w*\s+на\s+онлайн-?обучен",
    re.I,
)

CONTEXT_GADGETS_RE = re.compile(
    r"\b(?:клавиатур[а-я]*|наушник[а-я]*|колонк[а-я]*|гаджет[а-я]*|приставк[а-я]*|техник[а-я]*)\b",
    re.I,
)
GADGET_PRIZE_CONTEXT_RE = re.compile(
    r"приз|подарк|наград|победител|каждому|место|выигр|разыгр|получат",
    re.I,
)
# Strict left boundary prevents matching "некоммерческих"
MERCH_RE = re.compile(r"(?:^|[\s(,.:;-])мерч[а-я]*\b|\bmerch(?:andise)?\b", re.I)

CAREER_OFFER_RE = re.compile(
    r"фаст[- ]?трек|fast[- ]?track|стажировк|оффер|\boffer\b|трудоустройств|"
    r"приглашени[ея]\s+в\s+команд|упрощ[её]нн\w+\s+отбор",
    re.I,
)

# Pattern 1: Prefix currency ($12,500, €25,000, ₹100, $50K, USD 50K)
PREFIX_CUR_RE = re.compile(
    r"(?P<cur>\$|USD|EUR|€|₹|INR)\s*"
    r"(?P<num>\d{1,3}(?:[\s,]\d{3})+|\d+(?:[.,]\d+)?)\s*"
    r"(?P<mult>млрд|млн|миллион[а-я]*|тыс\.?|тысяч[а-я]*|[kKmMbBкК])?"
    r"(?:\s*(?P<cur2>USDT|USD|EUR))?"
    r"(?![A-Za-zА-Яа-яЁё0-9])",
    re.I,
)

# Pattern 2: Suffix currency (2 млн рублей, 300К руб, 2 400 000 ₸+, 35 000 BYN, 1 500 000 ₽)
SUFFIX_CUR_RE = re.compile(
    r"(?<![A-Za-zА-Яа-яЁё0-9])"
    r"(?P<num>\d{1,3}(?:[\s]\d{3})+|\d+(?:[.,]\d+)?)\s*"
    r"(?P<mult>млрд|млн|миллион[а-я]*|тыс\.?|тысяч[а-я]*|[kKmMкК])?\s*"
    r"(?P<cur>₽|руб(?:л[а-я]*)?\.?|₸|тенге|BYN|бел\.?\s*руб[а-я]*\.?|USDT|USD|EUR|€|\$|INR|₹)"
    r"(?![A-Za-zА-Яа-яЁё])",
    re.I,
)

# Pattern 3: Bare scale (1,5 млн / 500 тыс) — ONLY accepted when PRIZE_STRONG_RE is in the clause
BARE_SCALE_RE = re.compile(
    r"(?<![A-Za-zА-Яа-яЁё0-9])"
    r"(?P<num>\d+(?:[.,]\d+)?)\s*"
    r"(?P<mult>млрд|млн|миллион[а-я]*|тыс\.?|тысяч[а-я]*)"
    r"(?![A-Za-zА-Яа-яЁё0-9])",
    re.I,
)


def _norm_currency(raw: str | None) -> str:
    s = (raw or "").strip().lower()
    if s in ("$", "usd"):
        return "USD"
    if s in ("€", "eur"):
        return "EUR"
    if s in ("₸", "тенге"):
        return "KZT"
    if s.startswith(("byn", "бел")):
        return "BYN"
    if s == "usdt":
        return "USDT"
    if s in ("₹", "inr"):
        return "INR"
    return "RUB"


def _parse_number(raw_num: str, raw_mult: str | None) -> tuple[float | None, bool]:
    """Parse number and scale multiplier. Returns (amount, is_billion)."""
    s = raw_num.strip().replace("\u00a0", " ").replace("\u202f", " ")
    # Space-grouped integer like "1 500 000" or "2 400 000"
    if re.fullmatch(r"\d{1,3}(?: \d{3})+", s):
        val = float(s.replace(" ", ""))
    elif re.fullmatch(r"\d{1,3}(?:,\d{3})+", s):
        # Comma-grouped English thousands like "12,500" or "25,000"
        val = float(s.replace(",", ""))
    else:
        s_clean = s.replace(" ", "").replace(",", ".")
        try:
            val = float(s_clean)
        except ValueError:
            return None, False

    m = (raw_mult or "").strip().lower().rstrip(".")
    if m in ("млрд", "b"):
        return val * 1_000_000_000.0, True
    if m in ("млн", "m") or m.startswith("миллион"):
        return val * 1_000_000.0, False
    if m in ("тыс", "k", "к") or m.startswith("тысяч"):
        return val * 1_000.0, False
    return val, False


def extract_prizes(
    text: str,
    fx_rates: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Extract prize pool, currency, prize_type, entry_fee, and gadget/career signals."""
    rates = fx_rates or DEFAULT_FX_RATES
    if not text:
        return {
            "prize_rub": None,
            "prize_raw_amount": None,
            "prize_currency": None,
            "prize_type": "none",
            "has_prize": False,
            "prize_breakdown_rub": [],
            "entry_fee_rub": None,
            "is_paid_entry": False,
            "has_gadgets": False,
            "has_career": False,
            "gadget_hits": [],
            "evidence": "",
        }

    prize_candidates: list[tuple[int, float, str, str]] = []  # (rub, raw_amount, cur, snippet)
    fee_candidates: list[int] = []
    breakdown_vals: list[int] = []

    clauses = [c.strip() for c in CLAUSE_SPLIT_RE.split(text) if c.strip()]

    for clause in clauses:
        is_fee_clause = bool(FEE_CUE_RE.search(clause))
        is_neg_clause = bool(NEG_MONEY_CLAUSE_RE.search(clause))
        has_prize_cue = bool(PRIZE_STRONG_RE.search(clause))

        # Skip salary/investment/revenue clauses unless explicit prize cue overrides
        if is_neg_clause and not has_prize_cue:
            continue

        used_spans: list[tuple[int, int]] = []

        def _overlaps(a: int, b: int) -> bool:
            return any(not (b <= ua or a >= ub) for ua, ub in used_spans)

        def _handle_match(m: re.Match[str], cur_raw: str | None, is_bare: bool) -> None:
            if _overlaps(m.start(), m.end()):
                return
            after = clause[m.end() : m.end() + 35]
            if AUDIENCE_AFTER_RE.match(after):
                return
            amt, is_bn = _parse_number(m.group("num"), m.group("mult"))
            if amt is None or amt <= 0 or is_bn:
                return
            cur = _norm_currency(cur_raw)
            rub = int(round(amt * rates.get(cur, 1.0)))

            # Local entry-fee check (tight window around amount inside clause)
            local_win = clause[max(0, m.start() - 35) : min(len(clause), m.end() + 35)]
            if is_fee_clause or FEE_CUE_RE.search(local_win):
                if 50 <= rub <= 500_000:
                    fee_candidates.append(rub)
                used_spans.append((m.start(), m.end()))
                return

            if is_bare and not has_prize_cue:
                return

            # Require plausible prize bounds (50k+ for bare ₽ without explicit prize cue)
            min_rub = 10_000 if (has_prize_cue or cur != "RUB") else 50_000
            if not (min_rub <= rub <= 100_000_000):
                return

            # Extra check: if RUB with no prize cue, verify it's not a random low/unrelated number
            if not has_prize_cue and cur == "RUB":
                if not re.search(r"₽|руб", m.group(0), re.I):
                    return
                if not re.search(r"хакатон|конкурс|чемпионат|соревнован|геймтон|приз|фонд|млн|тыс|₽|ии-?агент|задач|решени", clause, re.I):
                    return

            used_spans.append((m.start(), m.end()))
            prize_candidates.append((rub, amt, cur, clause[:140]))
            if re.search(r"(?:1|2|3|перв|втор|трет)\w*[- ]?е?\s+мест", local_win, re.I):
                breakdown_vals.append(rub)

        for m in PREFIX_CUR_RE.finditer(clause):
            c2 = m.group("cur2")
            _handle_match(m, c2 or m.group("cur"), is_bare=False)

        for m in SUFFIX_CUR_RE.finditer(clause):
            _handle_match(m, m.group("cur"), is_bare=False)

        if has_prize_cue:
            for m in BARE_SCALE_RE.finditer(clause):
                _handle_match(m, "RUB", is_bare=True)

    # Best monetary prize
    prize_rub: int | None = None
    prize_raw_amount: float | None = None
    prize_currency: str | None = None
    evidence = ""
    if prize_candidates:
        prize_candidates.sort(key=lambda x: x[0], reverse=True)
        prize_rub, prize_raw_amount, prize_currency, evidence = prize_candidates[0]

    entry_fee_rub = min(fee_candidates) if fee_candidates else None
    is_paid_entry = entry_fee_rub is not None

    # Non-cash tangible prizes & career value
    gadget_hits = [g.lower().strip() for g in HIGH_VALUE_GADGETS_RE.findall(text)]
    # Context-dependent hardware (e.g. "клавиатуры, наушники" ONLY in prize context, not "разминайте клавиатуру")
    for clause in clauses:
        if CONTEXT_GADGETS_RE.search(clause) and GADGET_PRIZE_CONTEXT_RE.search(clause):
            gadget_hits.extend(g.lower().strip() for g in CONTEXT_GADGETS_RE.findall(clause))
    gadget_hits = list(dict.fromkeys(gadget_hits))

    has_substantial_gadgets = bool(gadget_hits)
    has_merch = bool(MERCH_RE.search(text))
    has_career = bool(CAREER_OFFER_RE.search(text))

    is_trading = bool(TRADING_ACCOUNT_RE.search(text))
    is_grant_credits = bool(GRANT_CREDITS_RE.search(text))

    # Strict prize_type classification (R07 §5.3-3B)
    if prize_rub is not None:
        if is_trading:
            prize_type = "trading_account"
        elif is_grant_credits:
            prize_type = "grant_credits"
        elif has_substantial_gadgets or has_career:
            prize_type = "mixed"
        else:
            prize_type = "cash"
    else:
        if has_substantial_gadgets and has_career:
            prize_type = "mixed"
        elif has_substantial_gadgets or has_merch:
            prize_type = "non_cash_goods"
        elif has_career:
            prize_type = "career_offer"
        else:
            prize_type = "none"

    # Substantial prize boolean aligned with R10 rubric (merch/career alone != monetary/tangible prize)
    has_prize = bool(prize_rub is not None or has_substantial_gadgets)

    return {
        "prize_rub": prize_rub,
        "prize_raw_amount": prize_raw_amount,
        "prize_currency": prize_currency,
        "prize_type": prize_type,
        "has_prize": has_prize,
        "prize_breakdown_rub": sorted(set(breakdown_vals), reverse=True)[:5],
        "entry_fee_rub": entry_fee_rub,
        "is_paid_entry": is_paid_entry,
        "has_gadgets": has_substantial_gadgets,
        "has_career": has_career,
        "gadget_hits": gadget_hits,
        "evidence": evidence,
    }
