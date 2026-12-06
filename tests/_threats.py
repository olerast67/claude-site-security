# -*- coding: utf-8 -*-
"""Id пунктов справочника угроз references/threats/*.md для проверки поля refs у правил сканеров.

Пункт справочника начинается заголовком вида «### SEC-01 · Название (P0)»; refs правила должны
ссылаться только на такие id. Справочник лежит внутри навыка, поэтому проверка не пропускается."""
import re
from pathlib import Path

THREATS = Path(__file__).resolve().parent.parent / "references" / "threats"
_ID_RE = re.compile(r"(?m)^###\s+([A-Z]{2,6}-\d{2,3})\s*·")


def threat_ids():
    ids = set()
    for md in sorted(THREATS.glob("*.md")):
        ids |= set(_ID_RE.findall(md.read_text(encoding="utf-8")))
    return ids
