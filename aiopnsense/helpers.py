"""Shared aiopnsense helper utilities and decorators."""

from collections.abc import MutableMapping
from datetime import UTC, datetime, tzinfo
import ipaddress
import logging
import re
import traceback
from typing import Any, Protocol
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import aiohttp
import awesomeversion

from .exceptions import _INVALID_URL_ERROR_MESSAGE

_LOGGER: logging.Logger = logging.getLogger(__name__)
_REQUEST_ERROR_LOGGED_ATTRIBUTE = "_aiopnsense_request_error_logged"


class _RequestLoggingClient(Protocol):
    """Client state required by request outage logging helpers."""

    _request_outages: dict[tuple[str, str, str], int | None]


class _ExceptionLogDetails:
    """Lazily render redacted exception details for an emitted log record."""

    def __init__(self, error: Exception) -> None:
        """Capture safe exception details before creating a log record.

        Args:
            error (Exception): Caught exception to redact and render.
        """
        self._error_type = type(error).__name__
        self._logged_message = _redacted_exception_message(error)
        self._traceback_snapshot = traceback.extract_tb(error.__traceback__)
        self._rendered: str | None = None

    def __str__(self) -> str:
        """Render the redacted message and traceback.

        Returns:
            str: Exception type, redacted message, and formatted traceback.
        """
        if self._rendered is None:
            self._rendered = (
                f"{self._error_type}: {self._logged_message}\n"
                f"{''.join(self._traceback_snapshot.format())}"
            )
        return self._rendered


def _redacted_exception_message(error: Exception) -> str:
    """Return exception text with URL credentials removed.

    Args:
        error (Exception): Exception whose message may contain a URL.

    Returns:
        str: Safe exception message for logging.
    """
    if isinstance(error, aiohttp.InvalidURL):
        return _INVALID_URL_ERROR_MESSAGE
    return re.sub(
        r"(://)([^:/@\s]+):([^@\s]+)@",
        r"\1<redacted>:<redacted>@",
        str(error),
    )


def _log_request_failure(
    client: _RequestLoggingClient,
    method: str,
    path: str,
    phase: str,
    level: int,
    message: str,
    *args: Any,
    error: BaseException | None = None,
    failure_status: int | None = None,
) -> None:
    """Log a request failure unless it repeats the active outage classification.

    Args:
        client (_RequestLoggingClient): Client holding request outage state.
        method (str): HTTP method used by the request.
        path (str): Requested API path.
        phase (str): ``probe`` for availability checks, ``request`` for data calls or
            ``stream`` for streaming reads.
        level (int): Log level for the first failure in the current outage.
        message (str): Failure message format.
        args (Any): Values for the failure message format.
        error (BaseException | None): Public exception that will be raised, if any.
        failure_status (int | None): Status that distinguishes a failure from
            other failures during the same outage.
    """
    key = (method.upper(), path, phase)
    if key in client._request_outages and client._request_outages[key] == failure_status:
        _LOGGER.debug(message, *args)
    else:
        client._request_outages[key] = failure_status
        _LOGGER.log(level, message, *args)
    if error is not None:
        _mark_request_error_logged(error)


def _log_request_recovery(
    client: _RequestLoggingClient,
    method: str,
    path: str,
    phase: str,
) -> None:
    """Log recovery after a successful request in the matching outage phase.

    Args:
        client (_RequestLoggingClient): Client holding request outage state.
        method (str): HTTP method used by the request.
        path (str): Requested API path.
        phase (str): ``probe`` for availability checks, ``request`` for data calls or
            ``stream`` for streaming reads.
    """
    key = (method.upper(), path, phase)
    if key in client._request_outages:
        del client._request_outages[key]
        _LOGGER.info("%s %s recovered for %s", method.upper(), phase, path)


def _mark_request_error_logged(error: BaseException) -> None:
    """Mark a public request exception as already reported by its transport layer.

    Args:
        error (BaseException): Exception passed through queue and public wrappers.
    """
    setattr(error, _REQUEST_ERROR_LOGGED_ATTRIBUTE, True)


def _is_request_error_logged(error: BaseException) -> bool:
    """Return whether a transport layer already reported this request exception.

    Args:
        error (BaseException): Exception caught by a higher request wrapper.

    Returns:
        bool: Whether the exception was already logged at the request boundary.
    """
    return bool(getattr(error, _REQUEST_ERROR_LOGGED_ATTRIBUTE, False))


def human_friendly_duration(seconds: int) -> str:
    """Convert a duration in seconds into a human-readable string.

    Args:
        seconds (int): Duration value, in seconds.

    Returns:
        str: Duration rendered as a readable string with
            month/week/day/hour/minute/second units.
    """
    months, seconds = divmod(
        seconds, 2419200
    )  # 28 days in a month (28 * 24 * 60 * 60 = 2419200 seconds)
    weeks, seconds = divmod(seconds, 604800)  # 604800 seconds in a week
    days, seconds = divmod(seconds, 86400)  # 86400 seconds in a day
    hours, seconds = divmod(seconds, 3600)  # 3600 seconds in an hour
    minutes, seconds = divmod(seconds, 60)  # 60 seconds in a minute

    duration: list = []
    if months > 0:
        duration.append(f"{months} month{'s' if months > 1 else ''}")
    if weeks > 0:
        duration.append(f"{weeks} week{'s' if weeks > 1 else ''}")
    if days > 0:
        duration.append(f"{days} day{'s' if days > 1 else ''}")
    if hours > 0:
        duration.append(f"{hours} hour{'s' if hours > 1 else ''}")
    if minutes > 0:
        duration.append(f"{minutes} minute{'s' if minutes > 1 else ''}")
    if seconds > 0 or not duration:
        duration.append(f"{seconds} second{'s' if seconds != 1 else ''}")

    return ", ".join(duration)


def trim_firmware_suffix(firmware_version: str | None) -> str | None:
    """Return the version part before an optional build metadata suffix.

    Args:
        firmware_version (str | None): Raw version string from OPNsense.

    Returns:
        str | None: Trimmed version if parseable as a non-empty string, otherwise ``None``.
    """
    if not firmware_version:
        return None
    trimmed_version = firmware_version.strip()
    if not trimmed_version:
        return None
    return trimmed_version.split("_", 1)[0]


_FIRMWARE_RELEASE_BASE = re.compile(
    r"([0-9]+\.[0-9]+)(?:\.(?:([ab])|r[0-9]+|[0-9]+(?:\.[0-9]+)*))?"
)
_PATCH_RELEASE_VERSION = re.compile(r"[vV]?([0-9]+(?:\.[0-9]+)+)(?:p([0-9]+))?")


def _is_development_base(version: str) -> bool:
    """Check whether the version is an alpha or beta without a build number.

    Args:
        version (str): Firmware version to check.

    Returns:
        bool: Whether the version names a development stage without a build.
    """
    match = _FIRMWARE_RELEASE_BASE.fullmatch(version)
    return match is not None and match[2] is not None


def _split_firmware_patch(version: str) -> tuple[str, int]:
    """Separate a numeric OPNsense patch release from its base version.

    Args:
        version (str): Firmware version, optionally whitespace-padded and prefixed
            with ``v`` or ``V``, without an underscore revision.

    Returns:
        tuple[str, int]: Base version and patch number, or the input and -1.
    """
    if match := _PATCH_RELEASE_VERSION.fullmatch(version.strip()):
        return match[1], int(match[2]) if match[2] is not None else -1
    return version, -1


def _numeric_base_components(base_version: str) -> tuple[int, ...] | None:
    """Return numeric components with insignificant trailing zeros removed.

    Args:
        base_version (str): Firmware base version without a hotfix suffix.

    Returns:
        tuple[int, ...] | None: Numeric components for a dotted numeric
            version, or ``None`` when the base contains a release suffix.
    """
    components = base_version.split(".")
    if not all(component.isascii() and component.isdecimal() for component in components):
        return None
    numeric_components = tuple(int(component) for component in components)
    while len(numeric_components) > 1 and numeric_components[-1] == 0:
        numeric_components = numeric_components[:-1]
    return numeric_components


def firmware_is_at_least(firmware_version: str | None, minimum_version: str) -> bool | None:
    """Compare firmware versions after trimming optional build suffixes.

    Numeric versions that differ only by trailing zero components, such as
    ``25.1.0`` and ``25.1``, are treated as equal, so each satisfies the other
    as a minimum. A patch release is newer than its base version. Other version
    suffixes retain AwesomeVersion's ordering.

    Args:
        firmware_version (str | None): Raw firmware version reported by OPNsense.
        minimum_version (str): Minimum comparable firmware version.

    Returns:
        bool | None: ``True`` when the installed version is at or above the
            minimum, ``False`` when it is below the minimum, or ``None`` when
            the version cannot be compared.
    """
    comparable_firmware = trim_firmware_suffix(firmware_version)
    if comparable_firmware is None:
        return None
    try:
        firmware_base, firmware_patch = _split_firmware_patch(comparable_firmware)
        minimum_base, minimum_patch = _split_firmware_patch(minimum_version)
        firmware_components = _numeric_base_components(firmware_base)
        if firmware_components is not None and firmware_components == _numeric_base_components(
            minimum_base
        ):
            return firmware_patch >= minimum_patch
        return awesomeversion.AwesomeVersion(firmware_base) >= awesomeversion.AwesomeVersion(
            minimum_base
        )
    except (
        awesomeversion.exceptions.AwesomeVersionCompareException,
        TypeError,
        ValueError,
    ):
        return None


def firmware_is_newer(firmware_version: str | None, comparison_version: str | None) -> bool | None:
    """Compare firmware versions with numeric patches and hotfix revisions.

    Numeric base versions that differ only by trailing zero components are
    treated as equivalent before comparing patch numbers and then hotfix revisions.
    Within a series, alpha builds precede beta builds, release candidates and
    stable releases. Alpha and beta builds compare by build number within their
    stage and are incomparable with other series. Other base versions retain
    AwesomeVersion's ordering, including release suffixes.

    Args:
        firmware_version (str | None): Raw firmware version reported by OPNsense.
        comparison_version (str | None): Firmware version to compare against.

    Returns:
        bool | None: ``True`` when ``firmware_version`` is newer than
            ``comparison_version``, ``False`` when it is not newer, or ``None``
            when either version cannot be compared.
    """

    def _normalize_firmware_version_for_update(version: str | None) -> tuple[str, int] | None:
        """Separate the base version from its optional numeric hotfix revision.

        Args:
            version (str | None): Raw firmware version from OPNsense.

        Returns:
            tuple[str, int] | None: Base version and revision, using zero when
                no suffix is present, or ``None`` for malformed versions.
        """
        if not version:
            return None
        trimmed_version = version.strip()
        if not trimmed_version:
            return None

        if "_" not in trimmed_version:
            return trimmed_version, 0

        base_version, revision = trimmed_version.split("_", 1)
        if not base_version or not revision.isdecimal():
            return None
        return base_version, int(revision)

    try:
        comparable_firmware = _normalize_firmware_version_for_update(firmware_version)
        comparable_version = _normalize_firmware_version_for_update(comparison_version)
        if comparable_firmware is None or comparable_version is None:
            return None
        firmware_base, firmware_revision = comparable_firmware
        comparison_base, comparison_revision = comparable_version
        firmware_base, firmware_patch = _split_firmware_patch(firmware_base)
        comparison_base, comparison_patch = _split_firmware_patch(comparison_base)
        firmware_suffixes = (firmware_patch, firmware_revision)
        comparison_suffixes = (comparison_patch, comparison_revision)
        firmware_release = _FIRMWARE_RELEASE_BASE.fullmatch(firmware_base)
        comparison_release = _FIRMWARE_RELEASE_BASE.fullmatch(comparison_base)
        firmware_stage = firmware_release[2] if firmware_release else None
        comparison_stage = comparison_release[2] if comparison_release else None
        if firmware_stage or comparison_stage:
            if (
                not firmware_release
                or not comparison_release
                or firmware_release[1] != comparison_release[1]
            ):
                return None
            # Release candidates and stable releases both follow alpha and beta.
            stage_order = {"a": 0, "b": 1, None: 2}
            return (stage_order[firmware_stage], firmware_revision) > (
                stage_order[comparison_stage],
                comparison_revision,
            )
        firmware = awesomeversion.AwesomeVersion(firmware_base)
        comparison = awesomeversion.AwesomeVersion(comparison_base)
        if not firmware.valid or not comparison.valid:
            return None
        if firmware == comparison:
            return firmware_suffixes > comparison_suffixes
        firmware_components = _numeric_base_components(firmware_base)
        comparison_components = _numeric_base_components(comparison_base)
        if firmware_components is not None and firmware_components == comparison_components:
            return firmware_suffixes > comparison_suffixes
        return firmware > comparison
    except (
        awesomeversion.exceptions.AwesomeVersionCompareException,
        TypeError,
        ValueError,
    ):
        return None


def get_ip_key(item: MutableMapping[str, Any]) -> tuple:
    """Produce a sorting key for DHCP leases based on their IP addresses.

    Args:
        item (MutableMapping[str, Any]): Lease record used to derive an IP-aware
            sort key.

    Returns:
        tuple: Sort key that prioritizes valid IPv4/IPv6 addresses and pushes
            invalid or empty entries last.
    """
    address = item.get("address", None)

    if not address:
        # If the address is empty, place it at the end
        return (3, "")
    try:
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(address)
    except ValueError:
        return (2, "")
    else:
        # Sort by IP version (IPv4 first, IPv6 second), then by numerical value
        return (0 if ip_obj.version == 4 else 1, ip_obj)


def dict_get(data: MutableMapping[str, Any], path: str, default: Any | None = None) -> Any | None:
    """Extract a nested value from a mapping using dot notation.

    Args:
        data (MutableMapping[str, Any]): Source mapping to traverse.
        path (str): Dot-separated lookup path, including numeric list indexes.
        default (Any | None): Value returned when the path does not exist.

    Returns:
        Any | None: Nested value resolved from the dotted path, or the default
            when the path is missing.
    """
    path_parts: list = re.split(r"\.", path, flags=re.IGNORECASE)
    result: Any | None = data
    for key in path_parts:
        if key.isnumeric():
            key = int(key)
        if (isinstance(result, MutableMapping) and key in result) or (
            isinstance(result, list) and isinstance(key, int) and 0 <= key < len(result)
        ):
            result = result[key]
        else:
            result = default
            break

    return result


def timestamp_to_datetime(timestamp: int | None) -> datetime | None:
    """Convert a Unix timestamp into a timezone-aware datetime.

    Args:
        timestamp (int | None): Unix timestamp value to convert.

    Returns:
        datetime | None: Timezone-aware datetime derived from the timestamp, or
            ``None`` if no timestamp was provided.
    """
    if timestamp is None:
        return None
    utc_datetime = datetime.fromtimestamp(int(timestamp), tz=UTC)
    local_tzinfo = datetime.now().astimezone().tzinfo
    if isinstance(local_tzinfo, ZoneInfo):
        return utc_datetime.astimezone(local_tzinfo)
    local_tz_key = getattr(local_tzinfo, "key", None)
    if isinstance(local_tz_key, str):
        try:
            return utc_datetime.astimezone(ZoneInfo(local_tz_key))
        except ZoneInfoNotFoundError:
            pass
    return utc_datetime.astimezone()


def normalize_datetime(value: object, default_tz: tzinfo | None) -> str | None:
    """Return a timezone-aware ISO 8601 datetime string.

    Args:
        value (object): Raw datetime value to normalize.
        default_tz (tzinfo | None): Timezone assigned when ``value`` is naive.
            When ``None``, naive values are returned as ``None`` so callers can
            distinguish missing or unresolvable timezones.

    Returns:
        str | None: ISO 8601 timestamp including a UTC offset, or ``None``
            when the value is missing or malformed.
    """
    if not isinstance(value, str):
        return None
    try:
        parsed_date = datetime.fromisoformat(value)
    except ValueError:
        _LOGGER.debug("Failed to parse datetime: %s", value)
        return None
    if parsed_date.tzinfo is None:
        if default_tz is None:
            return None
        parsed_date = parsed_date.replace(tzinfo=default_tz)
    return parsed_date.isoformat()


def try_to_int(value: Any | None, retval: int | None = None) -> int | None:
    """Convert a value to ``int`` and return a fallback on conversion failure.

    Args:
        value (Any | None): Value to coerce.
        retval (int | None): Value returned when conversion fails.

    Returns:
        int | None: Converted integer value, or ``retval`` when conversion is
            not possible.
    """
    if value is None:
        return retval
    try:
        return int(value)
    except ValueError, TypeError:
        return retval


def try_to_float(value: Any | None, retval: float | None = None) -> float | None:
    """Convert a value to ``float`` and return a fallback on conversion failure.

    Args:
        value (Any | None): Value to coerce.
        retval (float | None): Value returned when conversion fails.

    Returns:
        float | None: Converted float value, or ``retval`` when conversion is
            not possible.
    """
    if value is None:
        return retval
    try:
        return float(value)
    except ValueError, TypeError:
        return retval


def coerce_bool(value: Any) -> bool:
    """Normalize values that may represent booleans.

    Args:
        value (Any): Arbitrary state value returned by backend APIs.

    Returns:
        bool: Parsed boolean interpretation for common numeric/string variants.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int | float):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return False


def normalize_lookup_token(value: Any) -> str:
    """Normalize values for case-insensitive token matching.

    Args:
        value (Any): Arbitrary value to normalize.

    Returns:
        str: Lower-cased, stripped string token used for comparisons.
    """
    if value is None:
        return ""
    return str(value).strip().lower()


def api_value_matches(value: object, expected: str) -> bool:
    """Compare a normalized OPNsense API value with its expected string.

    Args:
        value (object): API value to normalize; booleans become integer strings and
            all other values are converted directly to strings.
        expected (str): Expected normalized string value.

    Returns:
        bool: ``True`` when the normalized API value has the same string representation
        as ``expected``.
    """
    if isinstance(value, bool):
        value = int(value)
    return str(value) == expected
