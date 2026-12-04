"""Combine authorized original and English retrieval results with optional shared one-hop evidence."""
from . import english_index, lexical


def rank_text(service, avatar, space, records, ranked, query, english_query, depth):
    more = False
    copies = {}
    original_phrase = lexical.normalized(query)
    protected = {r['memory_id'] for r in ranked if original_phrase in lexical.normalized(r['content'])}
    if english_query is not None:
        copies = english_index.current(service, avatar, space, records)
        views = [dict(memory_id=r['memory_id'], content=copies.get(r['memory_id'], r['content'])) for r in records]
        english_hits, english_more, _ = lexical.rank(views, english_query, depth)
        english_phrase = lexical.normalized(english_query)
        english_exact = {r['memory_id'] for r in english_hits if english_phrase in lexical.normalized(r['content'])}
        # Give an exact source phrase priority over any derived text, then combine the two lists.
        scores = {}
        originals = {r['memory_id']: r for r in records}
        for channel in (ranked, english_hits):
            for position, r in enumerate(channel, 1):
                mid = r['memory_id']
                scores[mid] = scores.get(mid, 0) + 1 / position
        ordered = sorted(scores, key=lambda mid: (mid not in protected, mid not in english_exact, -scores[mid], mid))
        ranked = [originals[mid] for mid in ordered]
        protected.update(english_exact)
        more = english_more
    return ranked, more, copies, protected
