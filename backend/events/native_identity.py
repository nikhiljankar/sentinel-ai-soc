"""Provider-scoped native codes for structured collector submissions."""

import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

NativeFormat = Literal["windows_event_log", "linux_audit", "rfc5424", "generic"]
Provider = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[!-~](?:[ -~]*[!-~])?$")]
Code = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[!-~]+$")]
UnsignedCode = Annotated[int, Field(ge=0, le=2**64 - 1)]
_AUDIT_TYPE = re.compile(r"[A-Z][A-Z0-9_]*")
_WINDOWS_ID = re.compile(r"[0-9]{1,5}")


class NativeEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    format: NativeFormat
    provider: Provider
    code: Code | None = None


class NativeEventInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    format: NativeFormat
    provider: Provider
    code: Code | UnsignedCode | None = None
    qualifiers: int | None = Field(default=None, ge=0, le=65535)

    @model_validator(mode="after")
    def validate_format(self):
        code = self.code
        if self.format == "windows_event_log":
            if code is not None and (not _WINDOWS_ID.fullmatch(str(code)) or int(code) > 65535):
                raise ValueError("Windows EventID must be an unsigned 16-bit decimal value")
            if self.qualifiers is not None and code is None:
                raise ValueError("Windows Qualifiers requires EventID")
        elif self.qualifiers is not None:
            raise ValueError("Qualifiers is supported only for Windows Event Log")
        if self.format == "linux_audit":
            if self.provider != "linux-audit" or (
                code is not None and (not isinstance(code, str) or not _AUDIT_TYPE.fullmatch(code))
            ):
                raise ValueError("Linux Audit requires provider linux-audit and an Audit record type")
        if self.format == "rfc5424":
            if (len(self.provider) > 48 or " " in self.provider or self.provider == "-"
                    or (code is not None and (not isinstance(code, str) or len(code) > 32))):
                raise ValueError("RFC 5424 requires a known APP-NAME and an optional MSGID string")
        return self

    def normalize(self) -> NativeEvent:
        provider = self.provider
        code = None if self.code is None else str(self.code)
        if self.format == "windows_event_log":
            provider = provider.lower()
            if code is not None:
                code = str(((self.qualifiers or 0) << 16) | int(code))
        elif self.format == "rfc5424" and code == "-":
            code = None
        return NativeEvent(format=self.format, provider=provider, code=code)
