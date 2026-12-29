import json, sys
from pathlib import Path
root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
import llm_judge, run_local_llm_radar

cat_p = root / "docs" / "catalog.json"
cache_p = root / "docs" / "llm_cache.json"
cache = json.loads(cache_p.read_text(encoding="utf-8"))
cat = json.loads(cat_p.read_text(encoding="utf-8"))

cleared = []
for item in cat.get("filtered_noise") or []:
    u = str(item.get("canonical_key") or item.get("url") or "")
    if item.get("llm_rejected") and u not in cache:
        item["llm_rejected"] = False
        item.pop("llm_verdict", None)
        cleared.append(u)
print("CLEARED:", cleared, flush=True)

updated = llm_judge.curate_catalog(cat, live=True, cache_path=cache_p)
cat_p.write_text(json.dumps(updated, ensure_ascii=False, indent=2), encoding="utf-8")
meta = updated["llm_judge"]
print("META:", json.dumps(meta, ensure_ascii=False), flush=True)
rescued = [x.get("title") + " | " + (x.get("url") or "") for x in updated["review"] if x.get("llm_rescued")]
print("RESCUED_ALL:", rescued, flush=True)
sha = run_local_llm_radar.push_files_to_github(
    ["docs/catalog.json", "docs/llm_cache.json"],
    f"Re-curate domain-agnostic hackathons & case championships (review={updated['review_count']}, rescued={meta['rescued_from_noise']})",
)
print("PUSHED_CATALOG:", sha, flush=True)
