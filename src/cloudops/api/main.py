from collections.abc import Awaitable, Callable
from time import perf_counter

from fastapi import FastAPI, Request, Response
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Histogram,
    generate_latest,
)

from cloudops.models.inventory import SystemInventory
from cloudops.providers.linux.inventory import LinuxInventoryProvider

app = FastAPI(
    title="ClyDog CloudOps",
    description="Enterprise Infrastructure Lifecycle Automation Platform",
    version="0.1.0",
)

provider = LinuxInventoryProvider()

REQUEST_COUNT = Counter(
    "cloudops_http_requests_total",
    "Total HTTP requests",
    ["method", "endpoint", "status"],
)

REQUEST_DURATION = Histogram(
    "cloudops_http_request_duration_seconds",
    "HTTP request duration in seconds",
    ["method", "endpoint"],
)


@app.middleware("http")
async def collect_metrics(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    start_time = perf_counter()
    status = 500

    try:
        response = await call_next(request)
        status = response.status_code
        return response
    finally:
        if request.url.path != "/metrics":
            route = request.scope.get("route")
            endpoint = getattr(route, "path", "unmatched")

            REQUEST_COUNT.labels(
                method=request.method,
                endpoint=endpoint,
                status=str(status),
            ).inc()

            REQUEST_DURATION.labels(
                method=request.method,
                endpoint=endpoint,
            ).observe(perf_counter() - start_time)


@app.get("/")
def root() -> dict[str, str]:
    return {
        "application": "ClyDog CloudOps",
        "version": "0.1.0",
        "status": "running",
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "healthy"}


@app.get(
    "/api/v1/inventory/linux",
    response_model=SystemInventory,
    tags=["Infrastructure Inventory"],
)
def linux_inventory() -> SystemInventory:
    return provider.discover()


@app.get("/metrics", include_in_schema=False)
def metrics() -> Response:
    return Response(
        content=generate_latest(),
        media_type=CONTENT_TYPE_LATEST,
    )
