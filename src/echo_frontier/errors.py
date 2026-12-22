"""Expected failures. Every message is safe to show and never quotes remote text."""


class EchoFrontierError(Exception):
    pass


class ConfigError(EchoFrontierError):
    """The configuration cannot support what was asked."""


class AcquisitionError(EchoFrontierError):
    """The requested package version could not be downloaded."""


class VersionNotFoundError(AcquisitionError):
    pass


class RegistryUnavailableError(AcquisitionError):
    """Network failure, server error or rate limit. Trying again later may work."""


class RegistryResponseError(AcquisitionError):
    """The registry answered with something we refuse to trust."""


class UnsupportedArtifactError(AcquisitionError):
    pass


class ArtifactTooLargeError(AcquisitionError):
    pass


class IntegrityError(AcquisitionError):
    """The download does not match the hash that the registry published."""


class ExtractionError(EchoFrontierError):
    """The archive could not be opened safely."""


class UnsafeArchiveError(ExtractionError):
    """The archive tried to write outside its own directory."""


class CorruptArchiveError(ExtractionError):
    pass


class ArchiveLimitError(ExtractionError):
    pass
