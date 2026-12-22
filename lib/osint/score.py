"""Confidence scoring for 'account X belongs to the seed' (spec 8.4)."""
import re
from collections import defaultdict
from urllib.parse import urlparse

FAMILY = {"http_only": "probe", "profile_data": "probe", "multi_tool": "probe", "bidirectional_link": "link",
          "one_way_link": "link", "same_id_across_rename": "identity", "ssh_key_match": "identity",
          "avatar_hash_match": "identity", "same_display_name": "attribute", "same_location_tz": "attribute"}
POINTS = {"http_only": 5, "profile_data": 40, "multi_tool": 15, "bidirectional_link": 30, "one_way_link": 15,
          "same_id_across_rename": 20, "ssh_key_match": 40, "avatar_hash_match": 10, "same_display_name": 5,
          "same_location_tz": 5, "common_handle": -20, "contradictory_dates": -15}
DICT_WORDS = {"admin", "test", "user", "john", "mike", "alex", "crypto", "trader", "bitcoin", "king", "dev", "love"}


def norm_url(u):
    p = urlparse(u if "//" in u else "https://" + u)
    return (p.netloc.lower().removeprefix("www.") + p.path.rstrip("/")).lower()


def is_common(handle, n_hits):
    return len(handle) <= 6 or handle.lower() in DICT_WORDS or n_hits > 50


def label(score, families):
    if score >= 70 and len(families) >= 2:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 15:
        return "LOW (lead)"
    return "appendix"


class Candidates:
    """key = (platform key, handle lower)"""
    def __init__(self):
        self.c = {}

    def add(self, hit):
        k = (hit["pkey"], hit["handle"].lower())
        e = self.c.setdefault(k, {"platform": hit["platform"], "pkey": hit["pkey"], "handle": hit["handle"], "url": hit["url"],
                                  "tools": set(), "ids": {}, "signals": {}, "links": set(), "text": "", "ids_usernames": {}})
        e["tools"].add(hit["tool"])
        if hit.get("ids"):
            e["ids"].update(hit["ids"])
        if hit["tool"] == "maigret" and hit.get("url"):
            e["url"] = hit["url"]
        e["ids_usernames"].update(hit.get("ids_usernames") or {})
        for l in hit.get("ids_links") or []:
            e["links"].add(norm_url(l))
        return e

    def sig(self, key, name, note=""):
        if key in self.c:
            self.c[key]["signals"][name] = note


def score_all(cands, canary_sites, seed, per_handle_counts):
    """seed: dict(handles:set, domains:set, urls:set (normalized seed-side links), names:set, avatars:set, locations:set,
    ssh_fps:set, rename_ids:set)."""
    out = []
    for k, e in cands.c.items():
        if e["pkey"] in canary_sites:
            e["score"], e["label"], e["note"] = 0, "appendix", "canary handle also 'found' here: site scored 0"
            out.append(e)
            continue
        sig = e["signals"]
        ids = e["ids"]
        real = any(ids.get(x) for x in ("uid", "id", "created_at", "fullname", "name", "bio", "image", "created")) or bool(ids)
        sig["profile_data"] = "ids: " + ",".join(sorted(k2 for k2 in ids if not k2.startswith("_"))[:6]) if real else None
        if not real:
            sig["http_only"] = "HTTP-level hit only"
        if len(e["tools"]) >= 2:
            sig["multi_tool"] = "+".join(sorted(e["tools"]))
        # links
        mine = {norm_url(e["url"])} if e.get("url") else set()
        points_to_seed = any(any(d in l for d in seed["domains"]) or any(h.lower() in l for h in seed["handles"]) for l in e["links"])
        seed_points_here = bool(mine & seed["urls"])
        if points_to_seed and seed_points_here:
            sig["bidirectional_link"] = "profile links to seed and seed links back"
        elif points_to_seed or seed_points_here:
            sig["one_way_link"] = "profile links to seed" if points_to_seed else "seed pages link to this profile"
        # attributes
        dn = (ids.get("fullname") or ids.get("name") or "").lower()
        def _same(a, b):
            a, b = a.lower().strip(), b.lower().strip()
            return a == b or (len(a.split()) >= 2 and len(b.split()) >= 2 and (a in b or b in a))
        if dn and any(_same(dn, n) for n in seed["names"] if n):
            sig["same_display_name"] = ids.get("fullname") or ids.get("name")
        loc = (ids.get("location") or "").lower()
        if loc and any(l.lower() in loc for l in seed["locations"]):
            sig["same_location_tz"] = ids.get("location")
        h_img = seed.get("avatar_hash", {}).get(ids.get("image") or "")
        if h_img and h_img in seed["avatars"] and not e.get("is_known"):
            sig["avatar_hash_match"] = "avatar file hash equals an owner-known profile's avatar"
        if e["pkey"] in seed.get("rename_sites", set()):
            sig["same_id_across_rename"] = "same numeric ID across rename"
        if e["pkey"] in seed.get("ssh_sites", set()):
            sig["ssh_key_match"] = "same SSH key fingerprint"
        if is_common(e["handle"], per_handle_counts.get(e["handle"].lower(), 0)):
            sig["common_handle"] = f"short/common handle ({len(e['handle'])} chars)"
        s = sum(POINTS[n] for n, v in sig.items() if v is not None)
        if "profile_data" in sig and sig["profile_data"] is None:
            pass
        fams = {FAMILY[n] for n, v in sig.items() if v is not None and n in FAMILY and n != "http_only"}
        if not real and not (fams - {"probe"}):
            s = min(s, 39)  # HTTP 200 alone is capped at LEAD
        e["score"], e["label"] = max(s, 0), label(max(s, 0), fams | ({"probe"} if real else set()))
        e["signals"] = {n: v for n, v in sig.items() if v is not None}
        out.append(e)
    return out
