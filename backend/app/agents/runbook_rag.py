import math
import re
from collections import Counter
from typing import Any, Dict, List
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Runbook


TOKEN_RE = re.compile(r"[a-z0-9_]+")

# Lightweight deterministic vocabulary-hashed embedding so cosine similarity works offline without external APIs
EMBEDDING_DIM = 128


def chunk_text(text: str, max_chars: int = 450) -> List[str]:
    paragraphs = [p.strip() for p in text.split("\n\n") if p.strip()]
    chunks: List[str] = []
    current = ""
    for para in paragraphs:
        if len(current) + len(para) + 2 <= max_chars:
            current = f"{current}\n\n{para}".strip()
        else:
            if current:
                chunks.append(current)
            current = para
    if current:
        chunks.append(current)
    return chunks or [text[:max_chars]]


def compute_text_embedding(text: str) -> List[float]:
    vec = [0.0] * EMBEDDING_DIM
    tokens = TOKEN_RE.findall(text.lower())
    if not tokens:
        return vec
    counts = Counter(tokens)
    for tok, freq in counts.items():
        idx = hash(tok) % EMBEDDING_DIM
        vec[idx] += float(freq)
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0:
        vec = [round(v / norm, 6) for v in vec]
    return vec


def cosine_similarity(a: List[float], b: List[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def retrieve_relevant_runbooks(
    db: Session, query_text: str, top_r: int | None = None
) -> List[Dict[str, Any]]:
    settings = get_settings()
    limit = top_r or settings.RUNBOOK_TOP_R
    query_vec = compute_text_embedding(query_text)
    runbooks = db.query(Runbook).all()

    scored: List[Dict[str, Any]] = []
    for rb in runbooks:
        emb = rb.embedding_json or compute_text_embedding(f"{rb.title} {rb.category} {rb.content}")
        sim = cosine_similarity(query_vec, emb)
        # Boost slightly for direct keyword overlap in title/category
        q_tokens = set(TOKEN_RE.findall(query_text.lower()))
        rb_tokens = set(TOKEN_RE.findall(f"{rb.title} {rb.category}".lower()))
        overlap = len(q_tokens & rb_tokens)
        score = round(min(1.0, sim + 0.08 * overlap), 4)
        scored.append(
            {
                "slug": rb.slug,
                "title": rb.title,
                "category": rb.category,
                "similarity": score,
                "recommended_actions": rb.recommended_actions or [],
                "excerpt": (rb.chunks_json[0] if rb.chunks_json else rb.content[:400]),
            }
        )

    scored.sort(key=lambda x: x["similarity"], reverse=True)
    return scored[:limit]
