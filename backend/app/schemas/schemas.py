from datetime import datetime
from pydantic import BaseModel, EmailStr, field_validator
from typing import Optional


# ---- Auth ----

class LoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class MeResponse(BaseModel):
    id: int
    name: str
    email: str
    role: str
    is_active: bool

    class Config:
        from_attributes = True


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


# ---- Users ----

class UserCreate(BaseModel):
    name: str
    email: str
    password: str
    role: str = "viewer"


class UserUpdate(BaseModel):
    name: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None


class UserResponse(BaseModel):
    id: int
    name: str
    email: str
    role: str
    is_active: bool
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# ---- Hosts ----

class HostResponse(BaseModel):
    id: int
    hostname: str
    domain: Optional[str] = None
    status: str
    so_type: Optional[str] = "unknown"
    ping_status: Optional[str] = "unknown"
    last_ping: Optional[datetime] = None
    is_legacy: bool = False
    legacy_since: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    ip_address: Optional[str] = None
    ip_updated_at: Optional[datetime] = None
    dns_ip: Optional[str] = None
    dns_checked_at: Optional[datetime] = None
    # Motivo da última falha de coleta (issue #7): JSON simples — o frontend
    # faz o parse e monta a mensagem (ver frontend/js/collect-error.js)
    last_collect_error: Optional[str] = None
    last_collect_error_at: Optional[datetime] = None
    network_ip: Optional[str] = None  # IP em HostNetwork (anterior à migração) — não confirmado
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# ---- Checkin (payload do collector) ----

class HardwarePayload(BaseModel):
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    serial: Optional[str] = None
    cpu: Optional[str] = None
    ram_gb: Optional[float] = None
    bios_version: Optional[str] = None
    last_boot: Optional[str] = None
    last_user: Optional[str] = None


class DiskPayload(BaseModel):
    drive: Optional[str] = None
    total_gb: Optional[float] = None
    free_gb: Optional[float] = None
    filesystem: Optional[str] = None


class NetworkPayload(BaseModel):
    ip: Optional[str] = None
    mac: Optional[str] = None
    gateway: Optional[str] = None
    dns: Optional[str] = None
    adapter_name: Optional[str] = None


class LicensePayload(BaseModel):
    product: str  # "windows" ou "office"
    edition: Optional[str] = None
    version: Optional[str] = None
    channel: Optional[str] = None
    license_status: Optional[str] = None
    partial_product_key: Optional[str] = None
    oem_key_found: Optional[bool] = None
    click_to_run: Optional[bool] = None
    detection_method: Optional[str] = None


class SoftwarePayload(BaseModel):
    name: Optional[str] = None
    version: Optional[str] = None
    publisher: Optional[str] = None
    install_date: Optional[str] = None
    install_location: Optional[str] = None


class CheckinPayload(BaseModel):
    hostname: str
    domain: Optional[str] = None
    status: Optional[str] = None
    so_type: Optional[str] = None
    message: Optional[str] = None
    hardware: Optional[HardwarePayload] = None
    disks: Optional[list[DiskPayload]] = None
    network: Optional[list[NetworkPayload]] = None
    licenses: Optional[list[LicensePayload]] = None
    software: Optional[list[SoftwarePayload]] = None
    distro: Optional[dict] = None
    patches: Optional[list["PatchPayload"]] = None
    pending_updates: Optional[list["PendingUpdatePayload"]] = None
    patch_status: Optional[dict] = None


class PatchPayload(BaseModel):
    kb: Optional[str] = None
    description: Optional[str] = None
    installed_on: Optional[str] = None


class PendingUpdatePayload(BaseModel):
    kb: Optional[str] = None
    title: Optional[str] = None
    severity: Optional[str] = None
    reboot: Optional[bool] = False
    # IUpdate.Type (1 = software, 2 = driver). Opcional: collector antigo, sem o
    # campo, continua funcionando — o tipo fica desconhecido (NULL no banco).
    type: Optional[int] = None

    @field_validator("type", mode="before")
    @classmethod
    def _coerce_type(cls, v):
        """Aceita int ou string numérica; qualquer outro valor vira None (desconhecido)."""
        if v is None or isinstance(v, bool):
            return None
        try:
            iv = int(str(v).strip())
        except (TypeError, ValueError):
            return None
        return iv if 0 <= iv <= 32767 else None
