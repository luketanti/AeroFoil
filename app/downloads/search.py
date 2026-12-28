"""Combine normalized add-on results with the built-in search client."""
from itertools import islice
import logging

from app.addons import addons
from app.downloads.prowlarr import _normalize_result

logger = logging.getLogger(__name__)


def has_search_provider(config):
    return bool(addons.providers or (config.get("url") and config.get("api_key")))


def search_client(config, timeout_seconds, prowlarr_factory):
    builtin = None
    if config.get("url") and config.get("api_key"):
        builtin = prowlarr_factory(config["url"], config["api_key"], timeout_seconds=timeout_seconds)
    if not addons.providers:
        return builtin
    return CombinedSearch(builtin, timeout_seconds)


def _provider_result(name, item):
    title = item["title"]
    url = item["download_url"]
    protocol = item["protocol"]
    if not isinstance(title, str) or not title.strip() or protocol not in ("torrent", "usenet"):
        raise ValueError("Invalid title or protocol")
    if not isinstance(url, str) or not url.startswith(("https://", "http://", "magnet:?")):
        raise ValueError("Invalid download URL")
    return _normalize_result({
        "title": title,
        "protocol": protocol,
        "downloadUrl": url,
        "indexer": name,
        "size": item.get("size"),
        "seeders": item.get("seeders"),
        "leechers": item.get("leechers"),
        "ageMinutes": item.get("age_minutes"),
    })


class CombinedSearch:
    def __init__(self, builtin, timeout_seconds):
        self.builtin = builtin
        self.timeout_seconds = timeout_seconds

    def search(self, query, indexer_ids=None, categories=None, limit=100):
        results = []
        succeeded = False
        if self.builtin:
            try:
                results.extend(self.builtin.search(
                    query, indexer_ids=indexer_ids, categories=categories, limit=limit
                ))
                succeeded = True
            except Exception:
                logger.exception("Prowlarr search failed")
        for name, search in addons.providers.items():
            try:
                items = search(query, limit=limit, timeout_seconds=self.timeout_seconds)
                for item in islice(items, limit):
                    try:
                        results.append(_provider_result(name, item))
                    except (KeyError, TypeError, ValueError, OverflowError):
                        logger.warning("Skipped invalid search result from %s", name)
                succeeded = True
            except (Exception, SystemExit):
                logger.exception("Search provider %s failed", name)
        if not succeeded:
            raise RuntimeError("All download search providers failed.")
        return results
