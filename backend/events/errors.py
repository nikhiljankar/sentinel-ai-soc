"""Shared service-layer error type carried by the HTTP mapping layer.

Defined in a dependency-free module so event ingestion and detection services
can share one error type without circular imports.
"""


class EventServiceError(Exception):
    def __init__(self, status_code, detail):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
