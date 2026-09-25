"""
Container Component and Package Inventory Collector.
Maintains a strict separation between software inventory accounting and security vulnerability findings.
"""
from typing import List
from ..models import ContainerInventory, ContainerPackage


class InventoryCollector:
    """Collects and organizes software component inventory from container images."""

    @classmethod
    def collect(cls, packages: List[ContainerPackage]) -> ContainerInventory:
        os_count = sum(1 for p in packages if p.is_os_package)
        app_count = sum(1 for p in packages if not p.is_os_package)

        return ContainerInventory(
            packages=packages,
            os_package_count=os_count,
            app_package_count=app_count,
        )
