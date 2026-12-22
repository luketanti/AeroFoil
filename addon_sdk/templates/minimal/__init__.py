def register(api):
    api.ui.add_widget("Welcome", lambda: api.settings["message"], placement="profile", permission="user")
