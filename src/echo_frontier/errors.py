"""Expected failures. Every message is safe to show and never quotes remote text."""


class EchoFrontierError(Exception):
    pass


class ConfigError(EchoFrontierError):
    """The configuration cannot support what was asked."""


class FetchError(EchoFrontierError):
    """The requested package version could not be downloaded."""


class VersionNotFoundError(FetchError):
    pass


class RegistryUnavailableError(FetchError):
    """Network failure, server error or rate limit. Trying again later may work."""


class RegistryResponseError(FetchError):
    """The registry answered with something we refuse to trust."""


class UnsupportedArtifactError(FetchError):
    pass


class ArtifactTooLargeError(FetchError):
    pass


class IntegrityError(FetchError):
    """The download does not match the hash that the registry published."""


class ExtractionError(EchoFrontierError):
    """The archive could not be opened safely."""


class UnsafeArchiveError(ExtractionError):
    """The archive tried to write outside its own directory."""


class CorruptArchiveError(ExtractionError):
    pass


class ArchiveLimitError(ExtractionError):
    pass


class ModelError(EchoFrontierError):
    """A model call failed. Unless a subclass says otherwise, asking again will not help."""


class ModelAccessError(ModelError):
    """Bad credentials, unknown model, used-up limit or unsafe setup. No later call will work."""


class ModelUnavailableError(ModelError):
    """Timeout, overload or server error. Worth another try, after `wait` seconds if given."""

    def __init__(self, message: str, wait: float = 0) -> None:
        super().__init__(message)
        self.wait = wait


class ModelOutputError(ModelError):
    """The model answered, but not with valid data. Worth another try.

    `usable` holds the valid part of the answer, if there is one.
    """

    def __init__(self, message: str, usable: object = None) -> None:
        super().__init__(message)
        self.usable = usable
