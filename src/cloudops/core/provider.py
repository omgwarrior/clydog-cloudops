from abc import ABC, abstractmethod

from cloudops.models.inventory import SystemInventory


class InfrastructureProvider(ABC):
    """Base contract for infrastructure inventory providers."""

    @abstractmethod
    def discover(self) -> SystemInventory:
        """Discover system inventory."""
        raise NotImplementedError
