import re
from pathlib import Path
from typing import Optional, Set
from sqlalchemy.orm import Session

from app.models.domain import IOC, Vulnerability

BDU_NUM_RE = re.compile(r"(\d{4}-\d{4,6})")
DATE_RE = re.compile(r"(?<!\d)(\d{1,2})[./-](\d{1,2})[./-](\d{2,4})(?!\d)")
PREFIX_RE = re.compile(
    r"^(?:письмо\s+)?(?:фстэк(?:\s+россии)?\s*)?(?:№|No\.?|N°|N(?=\s*\d)|номер)?\s*",
    re.IGNORECASE,
)


def build_fstec_source_document(
    filename: Optional[str], fallback: Optional[str] = None
) -> str:
    """Формирует название вида 'Письмо ФСТЭК <имя файла без расширения>'."""
    stem = ""
    if filename:
        stem = " ".join(Path(filename).stem.strip().split())

    if not stem:
        stem = " ".join((fallback or "").strip().split())

    if not stem or stem.lower() == "без номера письма":
        return "Без номера письма"

    if re.match(r"^письмо\s+фстэк\b", stem, re.IGNORECASE):
        rest = re.sub(r"^письмо\s+фстэк\s*", "", stem, count=1, flags=re.IGNORECASE).strip()
        return f"Письмо ФСТЭК {rest}" if rest else "Письмо ФСТЭК"

    return f"Письмо ФСТЭК {stem}"


def extract_bdu_number(raw_bdu: Optional[str]) -> Optional[str]:
    """Возвращает канонический номер БДУ вида '2023-04167' или None."""
    if not raw_bdu:
        return None
    match = BDU_NUM_RE.search(raw_bdu)
    return match.group(1) if match else None


def normalize_letter_key(raw_doc: Optional[str]) -> Optional[str]:
    """
    Строит канонический ключ письма по номеру и дате.
    'Письмо ФСТЭК № 9924 от 05.11.2026' и '№ 9924 от 05-11-26' -> 'num:9924|date:2026-11-05'.
    """
    if not raw_doc:
        return None
    text = " ".join(raw_doc.strip().split())
    if not text or text.lower() == "без номера письма":
        return None

    norm_date = ""
    date_match = DATE_RE.search(text)
    if date_match:
        day, month, year = (
            int(date_match.group(1)),
            int(date_match.group(2)),
            int(date_match.group(3)),
        )
        if year < 100:
            year += 2000
        if 1 <= day <= 31 and 1 <= month <= 12:
            norm_date = f"{year:04d}-{month:02d}-{day:02d}"

    # Убираем найденную дату и служебные слова, оставляя номер письма
    without_date = (
        text[: date_match.start()] + " " + text[date_match.end() :]
        if date_match
        else text
    )
    without_date = re.sub(r"\bот\b", " ", without_date, flags=re.IGNORECASE)
    without_date = PREFIX_RE.sub("", without_date.strip())
    norm_num = re.sub(r"[\s_]+", "", without_date).strip(".,;:-/").lower()

    if norm_num and norm_date:
        return f"num:{norm_num}|date:{norm_date}"
    if norm_num:
        return f"num:{norm_num}"
    if norm_date:
        return f"date:{norm_date}"

    cleaned = re.sub(r"[^0-9a-zа-яё]+", "", text.lower())
    return f"raw:{cleaned}" if cleaned else None


def letter_exists_in_vulns(db: Session, source_doc: Optional[str]) -> bool:
    target_key = normalize_letter_key(source_doc)
    if not target_key:
        return False
    rows = (
        db.query(Vulnerability.source_document)
        .filter(Vulnerability.source_document.isnot(None))
        .distinct()
        .all()
    )
    return any(normalize_letter_key(row[0]) == target_key for row in rows)


def letter_exists_in_iocs(db: Session, source_doc: Optional[str]) -> bool:
    target_key = normalize_letter_key(source_doc)
    if not target_key:
        return False
    rows = (
        db.query(IOC.source)
        .filter(IOC.source.isnot(None))
        .distinct()
        .all()
    )
    return any(normalize_letter_key(row[0]) == target_key for row in rows)


def get_existing_bdu_numbers(db: Session) -> Set[str]:
    """Возвращает множество всех уже сохранённых номеров БДУ в БД."""
    rows = (
        db.query(Vulnerability.bdu)
        .filter(Vulnerability.bdu.isnot(None), Vulnerability.bdu != "—")
        .all()
    )
    result: Set[str] = set()
    for (bdu_val,) in rows:
        num = extract_bdu_number(bdu_val)
        if num:
            result.add(num)
    return result
