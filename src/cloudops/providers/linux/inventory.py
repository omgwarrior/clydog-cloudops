import platform
import socket

import psutil

from cloudops.core.provider import InfrastructureProvider
from cloudops.models.inventory import SystemInventory


class LinuxInventoryProvider(InfrastructureProvider):
    """Read-only Linux infrastructure discovery."""

    @staticmethod
    def _to_gib(value: int) -> float:
        return round(value / (1024**3), 2)

    def discover(self) -> SystemInventory:
        memory = psutil.virtual_memory()
        disk = psutil.disk_usage("/")

        return SystemInventory(
            hostname=socket.gethostname(),
            operating_system=platform.system(),
            kernel_version=platform.release(),
            architecture=platform.machine(),
            logical_cpus=psutil.cpu_count(logical=True) or 1,
            memory_total_gib=self._to_gib(memory.total),
            memory_available_gib=self._to_gib(memory.available),
            memory_usage_percent=memory.percent,
            disk_total_gib=self._to_gib(disk.total),
            disk_free_gib=self._to_gib(disk.free),
            disk_usage_percent=disk.percent,
        )
