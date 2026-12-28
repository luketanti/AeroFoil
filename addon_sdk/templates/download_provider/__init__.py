def register(api):
    api.register_search_provider(api.name, search)


def search(query, *, limit, timeout_seconds):
    # Replace the fixture with your authorized source. Respect the supplied timeout and limit.
    title = "Example Release NSW-GRP"
    if limit > 0 and all(word in title.casefold() for word in query.casefold().split()):
        yield {"title": title, "protocol": "torrent",
               "download_url": "https://example.invalid/release.torrent", "size": 1024}
