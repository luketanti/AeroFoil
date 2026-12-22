"""Search a local catalog and optionally report missing library content."""
import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


def register(api):
    global catalog_folder
    catalog_folder = api.locations.get("catalog_folder")
    api.register_search_provider("local_catalog", search)

    ui = api.ui
    ui.add_settings_tab(label="Local catalog")
    ui.add_page("catalog", "catalog.html", label="Local catalog", styles=["catalog.css"],
                scripts=["catalog.js"], components=[
                    {"type": "button", "label": "Check library completeness", "endpoint": "summary"}
                ])
    ui.add_nav_item("Catalog", "catalog", icon="bi-collection")
    ui.add_page("help", label="Catalog guide", permission="user", components=[
        {"type": "text", "value": "Ask your administrator to add releases to the local catalog."}
    ])
    ui.add_nav_item("Catalog guide", "help", icon="bi-info-circle")
    ui.add_endpoint("summary", lambda payload: summary(api))
    ui.add_endpoint("libraries", lambda payload: api.library.get_libraries())
    ui.add_endpoint("find", lambda payload: find(str(payload.get("query", ""))))
    ui.add_endpoint("queue", lambda payload: queue_entry(api, payload))
    ui.add_library_action("Check missing content", lambda: summary(api))

    def catalog_summary():
        message = f"{len(entries())} releases in this catalog"
        try:
            count = api.services.call("personal_shelf", "count")
        except LookupError:
            return message
        return f"{message}. Saved on My shelf: {count}."

    ui.add_widget("Local catalog", catalog_summary)
    ui.add_action("manage", "Check missing content", lambda: summary(api))
    ui.add_title_action("Search local catalog", lambda title_id: matches(api, title_id))
    ui.add_title_tab("Catalog", lambda title_id: matches(api, title_id))
    ui.add_download_action("Inspect", lambda item: f"{item['label']} - {item['state']}")
    api.locations.watch("catalog_folder", lambda folder: logger.info("Catalog folder changed"))


    def report():
        updates = api.library.get_missing_updates()
        dlc = api.library.get_missing_dlc()
        message = f"AeroFoil found {len(updates)} missing updates and {len(dlc)} missing DLC items."
        if api.settings["include_queue"]:
            message += f" Pending downloads: {len(api.downloads.get_queue()['pending'])}."
        logger.info(message)
        notify(api.settings, message)

    if api.settings["on_rebuild"]:
        api.on_library_change(report)
    if api.settings["hours"]:
        api.scheduler.every(hours=api.settings["hours"], callback=report)


def notify(settings, message):
    channel = settings["channel"]
    if channel == "Log only":
        return
    try:
        if channel == "Telegram":
            from app.notifications import send_telegram_message
            ok, _ = send_telegram_message(settings["bot_token"], settings["chat_id"], message)
            if ok:
                return
        elif channel == "Discord":
            import requests
            url = settings["webhook"]
            if url.startswith("https://discord.com/api/webhooks/"):
                response = requests.post(url, json={"content": message}, timeout=10, allow_redirects=False)
                if 200 <= response.status_code < 300:
                    return
    except Exception:
        # Transport exceptions can include a private token or webhook URL.
        logger.warning("Could not reach %s", channel)
        return
    logger.warning("Check the %s notification settings", channel)



def summary(api):
    updates = api.library.get_missing_updates()
    dlc = api.library.get_missing_dlc()
    total = len(api.library.get_titles())
    incomplete = {row["title_id"] for row in updates + dlc}
    return {"message": f"{len(updates)} updates and {len(dlc)} DLC items missing.",
            "progress": round(100 * (total - len(incomplete)) / total) if total else 0}


def matches(api, title_id):
    title = api.library.get_title(title_id)
    rows = find(title["name"]) if title else []
    return " / ".join(row["title"] for row in rows) or "No matching releases."


def find(query):
    terms = query.casefold().split()
    return [{"index": index, "title": item["title"]}
            for index, item in enumerate(entries())
            if all(term in item["title"].casefold() for term in terms)][:50]


def queue_entry(api, payload):
    index = payload.get("index")
    catalog = entries()
    if type(index) is not int or not 0 <= index < len(catalog):
        return "Select a valid release."
    item = catalog[index]
    if payload.get("title") != item["title"]:
        return "The catalog changed. Search again."
    if item["download_url"].startswith("https://example.invalid/"):
        return "Sample release only. Configure a real catalog first."
    destination = "destination" if api.locations.get("destination") else None
    ok, message = api.downloads.queue(item["download_url"], protocol=item["protocol"],
                                      expected_name=item["title"], destination=destination)
    return message


def entries():
    folder = catalog_folder or Path(__file__).parent
    return json.loads((folder / "catalog.json").read_text(encoding="utf-8"))


def search(query, *, limit, timeout_seconds):
    terms = query.casefold().split()
    for item in entries():
        if all(term in item["title"].casefold() for term in terms):
            yield item
