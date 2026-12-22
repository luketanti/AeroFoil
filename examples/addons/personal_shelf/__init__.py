"""A private collection for each account, with optional shared activity totals."""


def register(api):
    def shelf():
        return api.storage.get("titles", [], user=True)

    def toggle(title_id):
        def change(ids):
            if title_id in ids:
                return [item for item in ids if item != title_id]
            return ids + [title_id] if len(ids) < 10000 else ids

        ids = api.storage.update("titles", change, [], user=True)
        if title_id in ids:
            message = "Added to My shelf."
        elif len(ids) == 10000:
            return {"message": "My shelf is full."}
        else:
            message = "Removed from My shelf."
        api.events.emit("changed", {"count": len(ids)})
        return {"message": message, "refresh_library": True}

    def status(title_id):
        return "On My shelf." if title_id in shelf() else "Off My shelf."

    def summary():
        count = len(shelf())
        noun = "title" if count == 1 else "titles"
        return f"{api.current_user()['username']} has {count} saved {noun}."

    api.ui.add_settings_tab("Personal shelf")
    api.ui.add_title_action("Toggle My shelf", toggle, permission="shop")
    api.ui.add_title_tab("My shelf", status, permission="shop")
    api.ui.add_library_filter("My shelf", shelf, permission="shop")
    api.ui.add_widget("My shelf", summary, placement="profile", permission="shop")
    api.services.provide("count", lambda: len(shelf()))

    if api.settings.get("track_activity"):
        def count(key, amount=1):
            api.storage.update(key, lambda value: value + amount, 0)

        def totals():
            return (f"{api.storage.get('requests', 0)} requests, "
                    f"{api.storage.get('backups', 0)} backups, "
                    f"{api.storage.get('uploads', 0)} uploaded files")

        api.events.on("requests.created", lambda event: count("requests"))
        api.events.on("saves.created", lambda event: count("backups"))
        api.events.on("library.uploaded", lambda event: count("uploads", event["uploaded"]))
        api.ui.add_widget("Recorded activity", totals, placement="activity", id="totals")
