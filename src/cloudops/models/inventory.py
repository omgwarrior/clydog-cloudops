from pydantic import BaseModel, Field


class SystemInventory(BaseModel):
    """Validated infrastructure inventory model."""

    hostname: str
    operating_system: str
    kernel_version: str
    architecture: str

    logical_cpus: int = Field(ge=1)

    memory_total_gib: float = Field(ge=0)
    memory_available_gib: float = Field(ge=0)
    memory_usage_percent: float = Field(ge=0, le=100)

    disk_total_gib: float = Field(ge=0)
    disk_free_gib: float = Field(ge=0)
    disk_usage_percent: float = Field(ge=0, le=100)
