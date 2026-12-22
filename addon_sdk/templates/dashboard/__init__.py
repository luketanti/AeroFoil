def register(api):
    def report(payload):
        return {"message": f"{len(api.library.get_titles())} library titles"}

    api.ui.add_endpoint("report", report)
    api.ui.add_page("overview", label="Library overview", components=[
        {"type": "text", "value": "Count titles currently in the library."},
        {"type": "button", "label": "Refresh count", "endpoint": "report"},
    ])
    api.ui.add_nav_item("Library overview", "overview", icon="bi-bar-chart")
