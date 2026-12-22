def register(api):
    def missing():
        return {item["title_id"] for item in api.library.get_missing_updates()}

    def status(title_id):
        return "Update available" if title_id in missing() else "No known missing update"

    def record(event):
        api.storage.update("rebuilds", lambda count: count + 1, 0)

    api.events.on("library.rebuilt", record)
    api.ui.add_library_filter("Needs an update", missing)
    api.ui.add_title_tab("Update status", status)
    api.ui.add_widget("Library rebuilds", lambda: str(api.storage.get("rebuilds", 0)), placement="activity")
