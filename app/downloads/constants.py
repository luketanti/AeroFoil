DOWNLOADS_USER_AGENT = "AeroFoil/Downloads"
UNSUPPORTED_CLIENT_TYPE_MESSAGE = "Unsupported client type."
UNSUPPORTED_DOWNLOAD_PROTOCOL_MESSAGE = "Unsupported download protocol."


class DownloadClientError(RuntimeError):
    """The download client could not be polled.

    Listing functions raise this instead of returning an empty list, so callers
    never mistake an unreachable client for one with no downloads.
    """
