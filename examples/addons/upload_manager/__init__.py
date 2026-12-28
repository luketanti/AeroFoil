"""Admin-only example of browser transfers and server-side imports."""


def register(api):
    def ready():
        # Background jobs can move completed packages into this staging subdirectory.
        folder = api.locations.get_staging_dir() / "ready"
        folder.mkdir(exist_ok=True)
        if folder.is_symlink() or folder.resolve().parent != folder.parent.resolve():
            raise ValueError("Invalid staging directory")
        return {p.name: p for p in folder.iterdir() if p.is_file() and not p.is_symlink()
                and not p.name.startswith(".") and p.suffix.lower() in {".nsp", ".nsz", ".xci", ".xcz"}}

    def options(payload):
        return {"libraries": api.library.get_libraries(), "files": sorted(ready())}

    def publish(payload):
        name = payload.get("name")
        source = ready().get(name) if isinstance(name, str) else None
        library_id = payload.get("libraryId")
        if not source or type(library_id) is not int:
            return {"error": "Select an available package and library."}
        try:
            path = api.library.import_file(source, library_id)
        except FileExistsError:
            return {"error": "That filename already exists in the library."}
        except ValueError:
            return {"error": "The package or library is unavailable."}
        return {"name": path.name}

    api.ui.add_page("manager", "manager.html", label="Upload manager", scripts=["manager.js"])
    api.ui.add_nav_item("Upload manager", "manager", icon="bi-cloud-arrow-up")
    api.ui.add_endpoint("options", options)
    api.ui.add_endpoint("publish", publish)
