"""Telemetry and interface statistics methods for OPNsenseClient."""

from collections.abc import MutableMapping
from dataclasses import dataclass
from datetime import datetime, timedelta
import re
from typing import Any

from dateutil.parser import ParserError, UnknownTimezoneWarning, parse

from ._error_policy import _log_errors, _throws_errors
from ._styled_endpoint import _StyledEndpoint
from ._typing import AiopnsenseClientProtocol
from .const import AMBIGUOUS_TZINFOS
from .helpers import _LOGGER, dict_get, try_to_float, try_to_int

INTERFACE_OVERVIEW_EXPORT_ENDPOINT = "/api/interfaces/overview/export"
SYSTEM_MBUF_ENDPOINT = "/api/diagnostics/system/system_mbuf"
FIREWALL_PF_STATES_ENDPOINT = "/api/diagnostics/firewall/pf_states"
SYSTEM_RESOURCES_ENDPOINT = _StyledEndpoint(
    snake_case="/api/diagnostics/system/system_resources",
    camel_case="/api/diagnostics/system/systemResources",
)
SYSTEM_SWAP_ENDPOINT = "/api/diagnostics/system/system_swap"
SYSTEM_TIME_ENDPOINT = _StyledEndpoint(
    snake_case="/api/diagnostics/system/system_time",
    camel_case="/api/diagnostics/system/systemTime",
)
CPU_TYPE_ENDPOINT = _StyledEndpoint(
    snake_case="/api/diagnostics/cpu_usage/get_c_p_u_type",
    camel_case="/api/diagnostics/cpu_usage/getCPUType",
)
CPU_STREAM_ENDPOINT = "/api/diagnostics/cpu_usage/stream"
SYSTEM_DISK_ENDPOINT = _StyledEndpoint(
    snake_case="/api/diagnostics/system/system_disk",
    camel_case="/api/diagnostics/system/systemDisk",
)
GATEWAY_STATUS_ENDPOINT = "/api/routes/gateway/status"
SYSTEM_TEMPERATURE_ENDPOINT = _StyledEndpoint(
    snake_case="/api/diagnostics/system/system_temperature",
    camel_case="/api/diagnostics/system/systemTemperature",
)


class TelemetryMixin(AiopnsenseClientProtocol):
    """Telemetry methods for OPNsenseClient."""

    @dataclass(frozen=True, slots=True)
    class InterfaceSnapshot:
        """Logical and physical interfaces from one OPNsense overview response.

        Attributes:
            interfaces (MutableMapping[str, Any]): Existing normalized logical
                interface inventory keyed by OPNsense interface identifier.
            physical_interfaces (MutableMapping[str, Any]): Physical interface
                Ethernet rows keyed by device name. Rows preserve the fields
                supplied by OPNsense, including an empty logical identifier for
                an unassigned device.
        """

        interfaces: MutableMapping[str, Any]
        physical_interfaces: MutableMapping[str, Any]

    @staticmethod
    def _usage_percent(
        used: int | None,
        total: int | None,
        default: int | None = None,
    ) -> int | None:
        """Calculate a rounded usage percentage for valid integer counters.

        Args:
            used (int | None): Used amount.
            total (int | None): Total capacity.
            default (int | None, optional): Value returned for invalid or zero totals.

        Returns:
            int | None: Rounded percentage, or ``default`` when counters are invalid.
        """
        if isinstance(used, int) and isinstance(total, int) and total > 0:
            return round(used / total * 100)
        return default

    @_log_errors
    async def get_telemetry(self) -> MutableMapping[str, Any]:
        """Return consolidated system telemetry from OPNsense.

        Returns:
            MutableMapping[str, Any]: Mapping containing ``mbuf``,
                ``pfstate``, ``memory``, ``system``, ``cpu``,
                ``filesystems``, and ``temps`` sections populated from the
                corresponding diagnostics endpoints. A missing inventory
                endpoint (404) supplies an empty list for ``filesystems`` or
                an empty mapping for ``temps``. With ``throw_errors=False``,
                a denied or failed inventory read, undecodable body, or
                incorrect inventory container sets only its section to
                ``None``. Strict mode propagates request and decoding errors
                and preserves the existing handling of decoded bodies.
        """
        telemetry: dict[str, Any] = {}
        telemetry["mbuf"] = await self._get_telemetry_mbuf()
        telemetry["pfstate"] = await self._get_telemetry_pfstate()
        telemetry["memory"] = await self._get_telemetry_memory()
        telemetry["system"] = await self._get_telemetry_system()
        telemetry["cpu"] = await self._get_telemetry_cpu()
        telemetry["filesystems"] = await self._get_telemetry_filesystems()
        telemetry["temps"] = await self._get_telemetry_temps()
        return telemetry

    @_log_errors
    async def get_interfaces(self) -> MutableMapping[str, Any] | None:
        """Return normalized interface status and counters.

        Returns:
            MutableMapping[str, Any] | None: Mapping keyed by OPNsense interface
                identifier. Each interface includes packet and byte counters,
                error counters, status, addresses, media, gateway and route
                metadata, MAC address, enabled flag, and VLAN tag when
                available. HTTP 404 returns an empty mapping. Forbidden reads,
                transient failures, and undecodable responses return ``None``
                when ``throw_errors`` is disabled and raise when enabled.
                A decoded body with the wrong shape returns ``None`` when
                ``throw_errors`` is disabled and an empty mapping when enabled.
        """
        snapshot = await self.get_interface_snapshot()
        return None if snapshot is None else snapshot.interfaces

    @_log_errors
    async def get_interface_snapshot(self) -> InterfaceSnapshot | None:
        """Return logical and physical interfaces from one overview request.

        The logical ``interfaces`` inventory has the same keys and normalized
        values as :meth:`get_interfaces`. The additive ``physical_interfaces``
        inventory is keyed by the nonempty device name and includes assigned and
        unassigned Ethernet rows that OPNsense explicitly classifies as physical.
        Requiring the kernel Ethernet interface type prevents a virtual PPP device
        omitted from OPNsense's virtual-device patterns from entering the physical
        inventory. Rows preserve all fields supplied by OPNsense without
        fabricating a logical identifier.

        Returns:
            InterfaceSnapshot | None: Both interface inventories collected from
                one API response. HTTP 404 returns a snapshot with empty
                inventories. Forbidden reads, transient failures, and undecodable
                responses return ``None`` when ``throw_errors`` is disabled and
                raise when enabled. A decoded body with the wrong shape returns
                ``None`` when ``throw_errors`` is disabled and an empty snapshot
                when enabled.
        """
        outcome = await self._fetch_endpoint_outcome(INTERFACE_OVERVIEW_EXPORT_ENDPOINT)
        if not outcome.is_data:
            _LOGGER.debug("Interface overview endpoint unavailable")
            if outcome.http_status != 404:
                return None
            return self.InterfaceSnapshot(interfaces={}, physical_interfaces={})
        interface_info = outcome.payload
        if not isinstance(interface_info, list):
            _LOGGER.debug("[get_interface_snapshot] Interface overview response is not a list")
            if not _throws_errors(self):
                return None
            return self.InterfaceSnapshot(interfaces={}, physical_interfaces={})
        interfaces: dict[str, Any] = {}
        physical_interfaces: dict[str, Any] = {}
        for ifinfo in interface_info:
            interface: dict[str, Any] = {}
            if not isinstance(ifinfo, MutableMapping):
                continue
            statistics = ifinfo.get("statistics", {})
            if not isinstance(statistics, MutableMapping):
                statistics = {}
            device = ifinfo.get("device")
            if (
                ifinfo.get("is_physical") is True
                and isinstance(device, str)
                and device
                and statistics.get("type") in {"Ethernet", "ISO 8802-3 CSMA/CD"}
            ):
                physical_interfaces[device] = dict(ifinfo)
            if ifinfo.get("identifier", "") == "":
                continue
            packets_received = try_to_int(statistics.get("packets received"))
            packets_transmitted = try_to_int(statistics.get("packets transmitted"))
            bytes_received = try_to_int(statistics.get("bytes received"))
            bytes_transmitted = try_to_int(statistics.get("bytes transmitted"))
            interface["inpkts"] = packets_received
            interface["outpkts"] = packets_transmitted
            interface["inbytes"] = bytes_received
            interface["outbytes"] = bytes_transmitted
            interface["inbytes_frmt"] = bytes_received
            interface["outbytes_frmt"] = bytes_transmitted
            interface["inerrs"] = try_to_int(statistics.get("input errors"))
            interface["outerrs"] = try_to_int(statistics.get("output errors"))
            interface["collisions"] = try_to_int(statistics.get("collisions"))
            interface["interface"] = ifinfo.get("identifier", "")
            interface["name"] = ifinfo.get("description", "")
            interface["status"] = ""
            if ifinfo.get("status", "") in {"down", "no carrier", "up"}:
                interface["status"] = ifinfo.get("status", "")
            elif ifinfo.get("status", "") == "associated":
                interface["status"] = "up"
            interface["ipv4"] = ifinfo.get("addr4", None)
            interface["ipv6"] = ifinfo.get("addr6", None)
            interface["media"] = ifinfo.get("media", None)
            interface["gateways"] = ifinfo.get("gateways", [])
            interface["routes"] = ifinfo.get("routes", [])
            interface["device"] = ifinfo.get("device", None)
            if ifinfo.get("macaddr", None) and ifinfo.get("macaddr", None) != "00:00:00:00:00:00":
                interface["mac"] = ifinfo.get("macaddr", None)
            interface["enabled"] = ifinfo.get("enabled", None)
            interface["vlan_tag"] = ifinfo.get("vlan_tag", None)
            interfaces[ifinfo.get("identifier", "")] = interface
        return self.InterfaceSnapshot(
            interfaces=interfaces,
            physical_interfaces=physical_interfaces,
        )

    @_log_errors
    async def _get_telemetry_mbuf(self) -> MutableMapping[str, Any]:
        """Collect mbuf usage telemetry.

        Returns:
            MutableMapping[str, Any]: Mapping containing current and total mbuf
                counts plus ``used_percent``.
        """
        outcome = await self._fetch_endpoint_outcome(SYSTEM_MBUF_ENDPOINT)
        if not outcome.is_data:
            _LOGGER.debug("Telemetry mbuf endpoint unavailable")
            return {}
        mbuf_info = outcome.mapping()
        mbuf: dict[str, Any] = {}
        mbuf["used"] = try_to_int(dict_get(mbuf_info, "mbuf-statistics.mbuf-current"))
        mbuf["total"] = try_to_int(dict_get(mbuf_info, "mbuf-statistics.mbuf-total"))
        mbuf["used_percent"] = self._usage_percent(mbuf["used"], mbuf["total"])
        return mbuf

    @_log_errors
    async def _get_telemetry_pfstate(self) -> MutableMapping[str, Any]:
        """Collect PF state table telemetry.

        Returns:
            MutableMapping[str, Any]: Mapping containing current and maximum PF
                state counts plus ``used_percent``.
        """
        outcome = await self._fetch_endpoint_outcome(FIREWALL_PF_STATES_ENDPOINT)
        if not outcome.is_data:
            _LOGGER.debug("Telemetry pfstate endpoint unavailable")
            return {}
        pfstate_info = outcome.mapping()
        pfstate: dict[str, Any] = {}
        pfstate["used"] = try_to_int(pfstate_info.get("current", None))
        pfstate["total"] = try_to_int(pfstate_info.get("limit", None))
        pfstate["used_percent"] = self._usage_percent(pfstate["used"], pfstate["total"])
        return pfstate

    @_log_errors
    async def _get_telemetry_memory(self) -> MutableMapping[str, Any]:
        """Collect memory and swap telemetry.

        Returns:
            MutableMapping[str, Any]: Mapping containing physical memory,
                memory used, and ``used_percent``. Adds swap totals and usage
                percentage when swap telemetry is available.
        """
        memory_outcome = await self._fetch_endpoint_outcome(SYSTEM_RESOURCES_ENDPOINT)
        if not memory_outcome.is_data:
            _LOGGER.debug("Telemetry memory endpoint unavailable")
            return {
                "physmem": None,
                "used": None,
                "used_percent": None,
            }
        memory_info = memory_outcome.mapping()
        memory: dict[str, Any] = {}
        memory["physmem"] = try_to_int(dict_get(memory_info, "memory.total"))
        memory["used"] = try_to_int(dict_get(memory_info, "memory.used"))
        memory["used_percent"] = self._usage_percent(memory["used"], memory["physmem"])
        swap_outcome = await self._fetch_endpoint_outcome(SYSTEM_SWAP_ENDPOINT)
        if not swap_outcome.is_data:
            _LOGGER.debug("Telemetry swap endpoint unavailable")
            return memory

        swap_info = swap_outcome.mapping()
        swap_rows = swap_info.get("swap")
        if not isinstance(swap_rows, list) or not swap_rows:
            return memory
        swap_row = swap_rows[0]
        if not isinstance(swap_row, MutableMapping):
            return memory
        memory["swap_total"] = try_to_int(swap_row.get("total"))
        memory["swap_reserved"] = try_to_int(swap_row.get("used"))
        memory["swap_used_percent"] = self._usage_percent(
            memory["swap_reserved"], memory["swap_total"], default=0
        )
        return memory

    @_log_errors
    async def _get_telemetry_system(self) -> MutableMapping[str, Any]:
        """Collect system time, uptime, boottime, and load telemetry.

        Returns:
            MutableMapping[str, Any]: Mapping containing boot time, uptime, and
                one-, five-, and fifteen-minute load averages when parseable.
        """
        time_outcome = await self._fetch_endpoint_outcome(SYSTEM_TIME_ENDPOINT)
        if not time_outcome.is_data:
            _LOGGER.debug("Telemetry system time endpoint unavailable")
            return {}
        time_info = time_outcome.mapping()
        system: dict[str, Any] = {}
        opnsense_tz = await self._get_opnsense_timezone(time_info.get("datetime"))

        try:
            systemtime: datetime = parse(time_info["datetime"], tzinfos=AMBIGUOUS_TZINFOS)
            if systemtime.tzinfo is None:
                systemtime = systemtime.replace(tzinfo=opnsense_tz)
        except (KeyError, ValueError, TypeError, ParserError, UnknownTimezoneWarning) as e:
            _LOGGER.warning(
                "Failed to parse opnsense system time (aka. datetime), using HA system time instead: %s. %s: %s",
                time_info.get("datetime"),
                type(e).__name__,
                e,
            )
            systemtime = datetime.now().astimezone()

        pattern = re.compile(r"^(?:(\d+)\s+days?,\s+)?(\d{2}):(\d{2}):(\d{2})$")
        match = pattern.match(time_info.get("uptime", ""))
        if match:
            days_str, hours_str, minutes_str, seconds_str = match.groups()
            days = try_to_int(days_str, 0) or 0
            hours = try_to_int(hours_str, 0) or 0
            minutes = try_to_int(minutes_str, 0) or 0
            seconds = try_to_int(seconds_str, 0) or 0

            uptime = days * 86400 + hours * 3600 + minutes * 60 + seconds

        boottime: datetime | None = None
        if "boottime" in time_info:
            try:
                boottime = parse(time_info["boottime"], tzinfos=AMBIGUOUS_TZINFOS)
                if boottime and boottime.tzinfo is None:
                    boottime = boottime.replace(tzinfo=opnsense_tz)
            except (ValueError, TypeError, ParserError, UnknownTimezoneWarning) as e:
                _LOGGER.info(
                    "Failed to parse opnsense boottime: %s. %s: %s",
                    time_info["boottime"],
                    type(e).__name__,
                    e,
                )

        if boottime:
            system["boottime"] = boottime.timestamp()
            if match:
                system["uptime"] = uptime
            else:
                system["uptime"] = int((systemtime - boottime).total_seconds())
        elif match:
            system["uptime"] = uptime
            boottime = systemtime - timedelta(seconds=system["uptime"])
            system["boottime"] = boottime.timestamp()
        else:
            _LOGGER.warning("Invalid uptime format")

        load_str: str = time_info.get("loadavg", "")
        load_list: list[str] = load_str.split(", ")
        if len(load_list) == 3:
            system["load_average"] = {
                "one_minute": try_to_float(load_list[0]),
                "five_minute": try_to_float(load_list[1]),
                "fifteen_minute": try_to_float(load_list[2]),
            }
        else:
            system["load_average"] = {
                "one_minute": None,
                "five_minute": None,
                "fifteen_minute": None,
            }
        return system

    @_log_errors
    async def _get_telemetry_cpu(self) -> MutableMapping[str, Any]:
        """Collect CPU core count and usage telemetry.

        Returns:
            MutableMapping[str, Any]: Mapping containing CPU core count and
                total/user/nice/system/interrupt/idle usage percentages when
                available.
        """
        cpu_type_outcome = await self._fetch_endpoint_outcome(CPU_TYPE_ENDPOINT)
        if not cpu_type_outcome.is_data:
            _LOGGER.debug("Telemetry CPU type endpoint unavailable")
            return {}
        cputype_info = cpu_type_outcome.sequence()
        if not len(cputype_info) > 0:
            return {}
        cpu: dict[str, Any] = {}
        cores_match = re.search(r"\((\d+) cores", cputype_info[0])
        cpu["count"] = try_to_int(cores_match.group(1)) if cores_match else 0

        stream_status = await self._check_endpoint_status(CPU_STREAM_ENDPOINT)
        if not stream_status.is_data:
            _LOGGER.debug("Telemetry CPU stream endpoint unavailable")
            return cpu
        cpustream_info = await self._get_from_stream(CPU_STREAM_ENDPOINT)
        # {"total":29,"user":2,"nice":0,"sys":27,"intr":0,"idle":70}
        cpu["usage_total"] = try_to_int(cpustream_info.get("total", None))
        cpu["usage_user"] = try_to_int(cpustream_info.get("user", None))
        cpu["usage_nice"] = try_to_int(cpustream_info.get("nice", None))
        cpu["usage_system"] = try_to_int(cpustream_info.get("sys", None))
        cpu["usage_interrupt"] = try_to_int(cpustream_info.get("intr", None))
        cpu["usage_idle"] = try_to_int(cpustream_info.get("idle", None))
        return cpu

    @_log_errors
    async def _get_telemetry_filesystems(self) -> list | None:
        """Collect filesystem telemetry entries from diagnostics.

        Returns:
            list | None: Filesystem device rows from OPNsense disk diagnostics,
                an empty list on HTTP 404, or ``None`` when errors are
                suppressed and the read fails or lacks a device list.
        """
        filesystems_outcome = await self._fetch_endpoint_outcome(SYSTEM_DISK_ENDPOINT)
        if not filesystems_outcome.is_data:
            _LOGGER.debug("Telemetry filesystem endpoint unavailable")
            return [] if filesystems_outcome.http_status == 404 else None
        filesystems_info = filesystems_outcome.mapping()
        if not isinstance(filesystems_info.get("devices"), list) and not _throws_errors(self):
            _LOGGER.debug("[get_telemetry] Filesystem response lacks a device list")
            return None
        filesystems: list = filesystems_info.get("devices", [])
        return filesystems

    @_log_errors
    async def get_gateways(self) -> MutableMapping[str, Any] | None:
        """Return OPNsense gateway status details.

        Returns:
            MutableMapping[str, Any] | None: Mapping keyed by gateway name, with each
                gateway row preserved from OPNsense and ``status`` normalized
                from the translated status when available. HTTP 404 returns an
                empty mapping. Other request or decoding failures return ``None``
                when ``throw_errors`` is off and raise an ``OPNsenseError`` when it is on.
                With ``throw_errors`` off, a decoded response with a missing or
                invalid ``items`` list or a failed backend status also returns ``None``.
        """
        gateways_outcome = await self._fetch_endpoint_outcome(GATEWAY_STATUS_ENDPOINT)
        if not gateways_outcome.is_data:
            _LOGGER.debug("Gateway status endpoint unavailable")
            return {} if gateways_outcome.http_status == 404 else None
        gateways_info = gateways_outcome.mapping()
        items = gateways_info.get("items", ())
        if not _throws_errors(self) and (
            not isinstance(items, list) or gateways_info.get("status") == "failed"
        ):
            _LOGGER.debug("[get_gateways] Gateway response did not report an inventory")
            return None
        gateways: dict[str, Any] = {}
        for gw_info in items:
            if isinstance(gw_info, MutableMapping) and "name" in gw_info:
                gateways[gw_info["name"]] = gw_info
        for gateway in gateways.values():
            gateway["status"] = gateway.pop("status_translated", gateway.get("status", "")).lower()
        return gateways

    @_log_errors
    async def _get_telemetry_temps(self) -> MutableMapping[str, Any] | None:
        """Collect temperature sensor telemetry.

        Returns:
            MutableMapping[str, Any] | None: Mapping keyed by temperature device
                id, with each value containing the numeric temperature, display
                name, and original device id. HTTP 404 yields an empty mapping,
                and a failed read or non-list body yields ``None`` when
                errors are suppressed.
        """
        temps_outcome = await self._fetch_endpoint_outcome(SYSTEM_TEMPERATURE_ENDPOINT)
        if not temps_outcome.is_data:
            _LOGGER.debug("Telemetry temperature endpoint unavailable")
            return {} if temps_outcome.http_status == 404 else None
        temps_info = temps_outcome.payload
        if not isinstance(temps_info, list):
            _LOGGER.debug("[get_telemetry] Temperature response is not a list")
            return {} if _throws_errors(self) else None
        temps: dict[str, Any] = {}
        for i, temp_info in enumerate(temps_info):
            temp: dict[str, Any] = {}
            temp["temperature"] = try_to_float(temp_info.get("temperature", 0), 0)
            temp["name"] = (
                f"{temp_info.get('type_translated', 'Num')} {temp_info.get('device_seq', i)}"
            )
            temp["device_id"] = temp_info.get("device", str(i))
            temps[temp_info.get("device", str(i)).replace(".", "_")] = temp
        return temps
