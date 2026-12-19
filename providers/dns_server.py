"""Remote DNS management client supporting Active Directory DC, PowerDNS, Technitium, and BIND RFC 2136."""

from dataclasses import dataclass
import ipaddress
import json
import os
import re
import shutil
import subprocess
from typing import Any
from urllib.parse import quote

import requests
import urllib3

try:
    from pypsrp.client import Client as PyPSRPClient
except ImportError:
    PyPSRPClient = None  # type: ignore[assignment,misc]


class DnsApiError(RuntimeError):
    """Raised when a remote DNS server rejects an operation or returns an error."""


SUPPORTED_RECORD_TYPES = ("A", "AAAA", "CNAME", "PTR", "TXT", "MX", "SRV", "NS")
_SAFE_DNS_TOKEN_RE = re.compile(r"^[A-Za-z0-9._@:/\-*]+$")


def _validate_dns_token(value: str, field_name: str) -> str:
    cleaned = str(value or "").strip()
    if not cleaned:
        raise DnsApiError(f"{field_name} is required.")
    if not _SAFE_DNS_TOKEN_RE.match(cleaned):
        raise DnsApiError(f"Invalid {field_name} '{cleaned}'.")
    return cleaned


def _validate_txt_value(value: str) -> str:
    cleaned = str(value or "").strip()
    if not cleaned:
        raise DnsApiError("Record value is required.")
    if any(ch in cleaned for ch in ("\r", "\n", "\0")):
        raise DnsApiError("TXT record value cannot contain control or newline characters.")
    return cleaned


def _parse_mx_value(value: str) -> tuple[int, str]:
    parts = str(value or "").strip().split()
    if len(parts) == 1:
        return 10, _validate_dns_token(parts[0], "MX target host")
    if len(parts) == 2 and parts[0].isdigit():
        pref = int(parts[0])
        if not 0 <= pref <= 65535:
            raise DnsApiError("MX priority must be between 0 and 65535.")
        return pref, _validate_dns_token(parts[1], "MX target host")
    raise DnsApiError("MX value must be '<priority> <mailserver>' (e.g. '10 mail.lab.local.').")


def _parse_srv_value(value: str) -> tuple[int, int, int, str]:
    parts = str(value or "").strip().split()
    if len(parts) != 4 or not all(p.isdigit() for p in parts[:3]):
        raise DnsApiError("SRV value must be '<priority> <weight> <port> <target>' (e.g. '0 100 443 host.lab.local.').")
    pri, wt, port = int(parts[0]), int(parts[1]), int(parts[2])
    if not (0 <= pri <= 65535 and 0 <= wt <= 65535 and 1 <= port <= 65535):
        raise DnsApiError("SRV priority/weight/port out of valid range.")
    target = _validate_dns_token(parts[3], "SRV target host")
    return pri, wt, port, target


def _normalize_record_value(rtype: str, value: str) -> str:
    if rtype == "TXT":
        return _validate_txt_value(value)
    if rtype == "MX":
        pref, mx = _parse_mx_value(value)
        return f"{pref} {mx}"
    if rtype == "SRV":
        pri, wt, port, target = _parse_srv_value(value)
        return f"{pri} {wt} {port} {target}"
    return _validate_dns_token(value, "Record value")


@dataclass(frozen=True)
class DnsServerConfig:
    """Connection parameters for a remote DNS server."""

    host: str
    provider: str = "active_directory"
    port: int | None = None
    zone: str = ""
    username: str = ""
    password: str = ""
    api_key: str = ""
    tsig_key_name: str = ""
    use_https: bool = False
    verify_ssl: bool = False
    timeout: float = 10.0

    def base_url(self, default_port: int) -> str:
        raw = self.host.strip().rstrip("/")
        if raw.startswith("http://") or raw.startswith("https://"):
            if self.port and ":" not in raw.split("://", 1)[1]:
                return f"{raw}:{self.port}"
            return raw
        scheme = "https" if self.use_https else "http"
        effective_port = self.port or default_port
        if ":" in raw and not raw.endswith("]"):
            return f"{scheme}://{raw}"
        return f"{scheme}://{raw}:{effective_port}"


def _canon_fqdn(name: str, zone: str) -> str:
    n = name.strip().rstrip(".")
    z = zone.strip().rstrip(".")
    if not n or n == "@":
        return f"{z}."
    if n.lower() == z.lower() or n.lower().endswith(f".{z.lower()}"):
        return f"{n}."
    return f"{n}.{z}."


def _short_record_name(fqdn: str, zone: str) -> str:
    n = fqdn.strip().rstrip(".")
    z = zone.strip().rstrip(".")
    if n.lower() == z.lower():
        return "@"
    suffix = f".{z}"
    if n.lower().endswith(suffix.lower()):
        return n[: -len(suffix)]
    return n


_DNSSEC_TYPES = frozenset({"DNSKEY", "DS", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "CDS", "CDNSKEY"})
_AD_PROTECTED_ZONES_PREFIXES = ("_msdcs.", "domaindnszones.", "forestdnszones.")
_DIRECTORY_SRV_PREFIXES = (
    "_msdcs",
    "_ldap.",
    "_kerberos.",
    "_kerberos-master.",
    "_kpasswd.",
    "_gc.",
)
_DIRECTORY_SUBTREE_MARKERS = ("._msdcs", "._sites", ".domaindnszones", ".forestdnszones")


def classify_dns_protection(
    zone: str,
    name: str,
    record_type: str,
    value: str = "",
    provider: str = "",
    dns_host: str = "",
    ns_targets: set[str] | None = None,
) -> str | None:
    """Return a protection reason string if a DNS record is critical infrastructure, else None."""
    z = str(zone or "").strip().rstrip(".").lower()
    raw_name = str(name or "").strip().rstrip(".")
    short_name = _short_record_name(raw_name, z).lower() if z and raw_name != "@" else (raw_name.lower() or "@")
    rtype = str(record_type or "").strip().upper()
    fqdn = _canon_fqdn(short_name, z).rstrip(".").lower() if z else short_name

    # 1. Universal DNS zone & DNSSEC infrastructure (all platforms: AD, BIND, PowerDNS, Technitium)
    if rtype == "SOA":
        return "Zone SOA record is required for DNS zone authority."
    if rtype in _DNSSEC_TYPES:
        return f"DNSSEC cryptographic record ({rtype}) is protected."
    if rtype == "NS" and short_name in ("@", z):
        return "Zone apex NS record is required for authoritative delegation."

    # 2. Directory system zones (_msdcs.*, DomainDnsZones.*, ForestDnsZones.*)
    if z.startswith(_AD_PROTECTED_ZONES_PREFIXES) or z == "_msdcs" or "._msdcs." in f"{z}.":
        return f"Directory system zone '{z}' is protected."

    # 3. Microsoft AD & Linux/Unix Identity (Samba AD / FreeIPA) SRV & locator records
    if (
        short_name in ("domaindnszones", "forestdnszones", "gc._msdcs", "ipa-ca")
        or short_name.startswith(_DIRECTORY_SRV_PREFIXES)
        or any(marker in short_name for marker in _DIRECTORY_SUBTREE_MARKERS)
    ):
        return "Directory / Kerberos / LDAP service infrastructure record is protected."

    # 4. Active Directory domain apex host records (represent Domain Controllers for SYSVOL/DFS/GPO)
    if provider == "active_directory" and short_name == "@" and rtype in ("A", "AAAA"):
        return "Active Directory domain apex host record (DC/SYSVOL) is protected."

    # 5. Primary nameserver / configured DNS host A/AAAA glue record
    clean_dns_host = str(dns_host or "").strip().rstrip(".").lower()
    if rtype in ("A", "AAAA"):
        if clean_dns_host and fqdn == clean_dns_host:
            return f"Configured DNS server host record ({clean_dns_host}) is protected."
        if ns_targets and fqdn in ns_targets:
            return f"Authoritative nameserver host record ({fqdn}) is protected."

    return None


class DnsServerClient:
    """Unified client for AD Domain Controller DNS, PowerDNS, Technitium, and BIND RFC 2136."""

    def __init__(self, config: DnsServerConfig) -> None:
        self.config = config
        self._session = requests.Session()
        if not config.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self._technitium_token: str = config.api_key.strip()

    def __enter__(self) -> "DnsServerClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        self._session.close()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def list_zones(self) -> list[dict[str, Any]]:
        p = self.config.provider
        if p == "active_directory":
            return self._ad_list_zones()
        if p == "powerdns":
            return self._pdns_list_zones()
        if p == "technitium":
            return self._tech_list_zones()
        if p == "bind_rfc2136":
            if not self.config.zone:
                return []
            return [{"name": self.config.zone.strip().rstrip("."), "type": "Primary (RFC 2136)", "is_reverse": "in-addr.arpa" in self.config.zone.lower()}]
        raise DnsApiError(f"Unsupported DNS provider: {p}")

    def list_records(self, zone: str) -> list[dict[str, Any]]:
        clean_zone = _validate_dns_token(zone, "DNS zone").rstrip(".")
        p = self.config.provider
        if p == "active_directory":
            records = self._ad_list_records(clean_zone)
        elif p == "powerdns":
            records = self._pdns_list_records(clean_zone)
        elif p == "technitium":
            records = self._tech_list_records(clean_zone)
        elif p == "bind_rfc2136":
            raise DnsApiError("BIND9 RFC 2136 (nsupdate) is write-only unless AXFR is configured.")
        else:
            raise DnsApiError(f"Unsupported DNS provider: {p}")

        ns_targets = {
            str(r.get("value") or "").strip().rstrip(".").lower()
            for r in records
            if str(r.get("type") or "").upper() == "NS" and str(r.get("value") or "").strip()
        }
        enriched: list[dict[str, Any]] = []
        for rec in records:
            reason = classify_dns_protection(
                zone=clean_zone,
                name=str(rec.get("name") or ""),
                record_type=str(rec.get("type") or ""),
                value=str(rec.get("value") or ""),
                provider=p,
                dns_host=self.config.host,
                ns_targets=ns_targets,
            )
            enriched.append(
                {
                    **rec,
                    "protected": bool(reason),
                    "protection_reason": reason or "",
                }
            )
        return enriched

    def add_record(
        self,
        zone: str,
        name: str,
        record_type: str,
        value: str,
        ttl: int = 3600,
        create_ptr: bool = False,
    ) -> dict[str, Any]:
        clean_zone = _validate_dns_token(zone, "DNS zone").rstrip(".")
        clean_name = _validate_dns_token(name, "Record name")
        rtype = str(record_type or "").strip().upper()
        if rtype not in SUPPORTED_RECORD_TYPES:
            raise DnsApiError(
                f"Unsupported record type '{rtype}'. Choose from: {', '.join(SUPPORTED_RECORD_TYPES)}"
            )
        clean_value = _normalize_record_value(rtype, value)
        ttl_val = max(60, min(int(ttl), 604800))

        reason = classify_dns_protection(
            zone=clean_zone,
            name=clean_name,
            record_type=rtype,
            value=clean_value,
            provider=self.config.provider,
            dns_host=self.config.host,
        )
        if reason:
            raise DnsApiError(f"Protected DNS entry cannot be modified manually: {reason}")

        p = self.config.provider
        if p == "active_directory":
            self._ad_add_record(clean_zone, clean_name, rtype, clean_value, ttl_val, create_ptr)
        elif p == "powerdns":
            self._pdns_mutate_record(clean_zone, clean_name, rtype, clean_value, ttl_val, remove=False)
        elif p == "technitium":
            self._tech_add_record(clean_zone, clean_name, rtype, clean_value, ttl_val, create_ptr)
        elif p == "bind_rfc2136":
            self._bind_nsupdate(clean_zone, clean_name, rtype, clean_value, ttl_val, remove=False)
        else:
            raise DnsApiError(f"Unsupported DNS provider: {p}")
        return {"ok": True, "zone": clean_zone, "name": clean_name, "type": rtype, "value": clean_value}

    def edit_record(
        self,
        zone: str,
        old_name: str,
        old_type: str,
        old_value: str,
        new_name: str,
        new_type: str,
        new_value: str,
        ttl: int = 3600,
    ) -> dict[str, Any]:
        """Generically edit/replace an existing DNS record across providers."""
        clean_zone = _validate_dns_token(zone, "DNS zone").rstrip(".")
        c_old_name = _validate_dns_token(old_name, "Original record name")
        c_old_type = str(old_type or "").strip().upper()
        if c_old_type not in SUPPORTED_RECORD_TYPES:
            raise DnsApiError(f"Unsupported original record type '{c_old_type}'.")
        c_old_value = _normalize_record_value(c_old_type, old_value)

        c_new_name = _validate_dns_token(new_name, "New record name")
        c_new_type = str(new_type or "").strip().upper()
        if c_new_type not in SUPPORTED_RECORD_TYPES:
            raise DnsApiError(f"Unsupported record type '{c_new_type}'.")
        c_new_value = _normalize_record_value(c_new_type, new_value)
        ttl_val = max(60, min(int(ttl), 604800))

        self.delete_record(clean_zone, c_old_name, c_old_type, c_old_value)
        try:
            self.add_record(clean_zone, c_new_name, c_new_type, c_new_value, ttl=ttl_val)
        except Exception as exc:
            # Attempt best-effort rollback of original record if replacement failed
            try:
                self.add_record(clean_zone, c_old_name, c_old_type, c_old_value, ttl=ttl_val)
            except Exception:
                pass
            raise DnsApiError(f"Failed to update record '{c_old_name}': {exc}") from exc

        return {"ok": True, "zone": clean_zone, "name": c_new_name, "type": c_new_type, "value": c_new_value, "ttl": ttl_val}

    def create_zone(
        self,
        zone_name: str = "",
        network_id: str = "",
    ) -> dict[str, Any]:
        """Create a forward or reverse DNS zone on the remote DNS server."""
        clean_net = str(network_id or "").strip()
        if clean_net:
            net = ipaddress.ip_network(clean_net, strict=False)
            clean_net = str(net)
        clean_zone = str(zone_name or "").strip().rstrip(".")
        if not clean_zone and not clean_net:
            raise DnsApiError("Specify a DNS zone name or a reverse subnet CIDR (e.g. 10.200.0.0/24).")
        if clean_zone:
            clean_zone = _validate_dns_token(clean_zone, "DNS zone")

        p = self.config.provider
        if p == "active_directory":
            self._ad_create_zone(clean_zone, clean_net)
        elif p == "powerdns":
            self._pdns_create_zone(clean_zone)
        elif p == "technitium":
            self._tech_create_zone(clean_zone)
        else:
            raise DnsApiError(f"Zone creation is not supported over RFC 2136 for '{p}'. Create the zone on the server first.")
        return {"ok": True, "zone": clean_zone or clean_net}

    def delete_record(
        self,
        zone: str,
        name: str,
        record_type: str,
        value: str,
    ) -> dict[str, Any]:
        clean_zone = _validate_dns_token(zone, "DNS zone").rstrip(".")
        clean_name = _validate_dns_token(name, "Record name")
        rtype = str(record_type or "").strip().upper()
        if rtype not in SUPPORTED_RECORD_TYPES:
            raise DnsApiError(f"Unsupported record type '{rtype}'.")
        clean_value = _normalize_record_value(rtype, value)

        reason = classify_dns_protection(
            zone=clean_zone,
            name=clean_name,
            record_type=rtype,
            value=clean_value,
            provider=self.config.provider,
            dns_host=self.config.host,
        )
        if reason:
            raise DnsApiError(f"Cannot delete protected DNS record: {reason}")

        p = self.config.provider
        if p == "active_directory":
            self._ad_delete_record(clean_zone, clean_name, rtype, clean_value)
        elif p == "powerdns":
            self._pdns_mutate_record(clean_zone, clean_name, rtype, clean_value, 3600, remove=True)
        elif p == "technitium":
            self._tech_delete_record(clean_zone, clean_name, rtype, clean_value)
        elif p == "bind_rfc2136":
            self._bind_nsupdate(clean_zone, clean_name, rtype, clean_value, 0, remove=True)
        else:
            raise DnsApiError(f"Unsupported DNS provider: {p}")
        return {"ok": True, "zone": clean_zone, "name": clean_name, "type": rtype, "value": clean_value}

    # ------------------------------------------------------------------
    # Active Directory DC DNS (Cross-platform WinRM/PSRP via pypsrp)
    # ------------------------------------------------------------------

    def _run_ad_powershell(self, remote_script: str, extra_env: dict[str, str] | None = None) -> Any:
        host = _validate_dns_token(self.config.host, "Domain Controller host")
        script_with_pref = "$ErrorActionPreference = 'Stop'\n" + remote_script
        env_vars = {str(k): str(v) for k, v in (extra_env or {}).items()}
        user = self.config.username.strip()
        password = self.config.password

        if PyPSRPClient is not None and user and password:
            is_ip = False
            try:
                ipaddress.ip_address(host)
                is_ip = True
            except ValueError:
                is_ip = False

            auth_mode = "ntlm" if is_ip else "negotiate"
            port = self.config.port or (5986 if self.config.use_https else 5985)
            try:
                psrp_client = PyPSRPClient(
                    host,
                    username=user,
                    password=password,
                    auth=auth_mode,
                    ssl=self.config.use_https,
                    port=port,
                    cert_validation=self.config.verify_ssl,
                    connection_timeout=int(max(5, self.config.timeout)),
                    read_timeout=int(max(10, self.config.timeout * 2)),
                )
                out_raw, streams, had_errors = psrp_client.execute_ps(
                    script_with_pref,
                    environment=env_vars or None,
                )
            except Exception as exc:
                raise DnsApiError(f"AD DNS WinRM/PSRP connection failed on {host}: {exc}") from exc

            if had_errors:
                err_msgs = "; ".join(str(e) for e in (streams.error or [])) or "Remote PowerShell error"
                raise DnsApiError(f"AD DNS command failed on {host}: {err_msgs}")

            out = (out_raw or "").strip()
            if not out:
                return []
            try:
                return json.loads(out)
            except json.JSONDecodeError as exc:
                raise DnsApiError(f"Unexpected JSON output from AD DNS on {host}: {out[:200]}") from exc

        if PyPSRPClient is None and not shutil.which("powershell.exe"):
            raise DnsApiError(
                "Cross-platform Active Directory DNS requires 'pypsrp'. Install with: pip install -r requirements.txt"
            )

        ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
        if not ps_exe:
            raise DnsApiError("Set DNS_USERNAME and DNS_PASSWORD (or install pypsrp) for AD DNS.")

        wrapper = (
            "$ErrorActionPreference = 'Stop'\n"
            "$dc = $env:NM_DNS_HOST\n"
            "$hasCred = ($env:NM_DNS_USER -ne '' -and $env:NM_DNS_PASS -ne '')\n"
            "$sb = {\n" + remote_script + "\n}\n"
            "if ($hasCred) {\n"
            "  $sec = ConvertTo-SecureString $env:NM_DNS_PASS -AsPlainText -Force\n"
            "  $cred = New-Object System.Management.Automation.PSCredential($env:NM_DNS_USER, $sec)\n"
            "  Invoke-Command -ComputerName $dc -Credential $cred -ScriptBlock $sb\n"
            "} else {\n"
            "  Invoke-Command -ComputerName $dc -ScriptBlock $sb\n"
            "}\n"
        )

        proc_env = os.environ.copy()
        proc_env["NM_DNS_HOST"] = host
        proc_env["NM_DNS_USER"] = user
        proc_env["NM_DNS_PASS"] = password
        proc_env.update(env_vars)

        try:
            proc = subprocess.run(
                [ps_exe, "-NoProfile", "-NonInteractive", "-Command", wrapper],
                env=proc_env,
                capture_output=True,
                text=True,
                timeout=max(10.0, self.config.timeout * 2),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise DnsApiError(f"Timed out connecting to Active Directory DNS on {host}.") from exc
        except OSError as exc:
            raise DnsApiError(f"Failed to invoke PowerShell for Active Directory DNS: {exc}") from exc

        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "Unknown PowerShell error").strip()
            raise DnsApiError(f"AD DNS command failed on {host}: {err}")

        out = (proc.stdout or "").strip()
        if not out:
            return []
        try:
            return json.loads(out)
        except json.JSONDecodeError as exc:
            raise DnsApiError(f"Unexpected JSON output from AD DNS on {host}: {out[:200]}") from exc

    def _ad_list_zones(self) -> list[dict[str, Any]]:
        script = (
            "Import-Module DnsServer\n"
            "$res = Get-DnsServerZone | Select-Object ZoneName, ZoneType, IsReverseLookupZone, IsDsIntegrated, IsAutoCreated\n"
            "@($res) | ConvertTo-Json -Depth 4 -Compress\n"
        )
        raw = self._run_ad_powershell(script)
        rows = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
        zones: list[dict[str, Any]] = []
        for item in rows:
            if not isinstance(item, dict):
                continue
            zname = str(item.get("ZoneName") or "").strip()
            if not zname:
                continue
            zones.append(
                {
                    "name": zname,
                    "type": str(item.get("ZoneType") or "Primary"),
                    "is_reverse": bool(item.get("IsReverseLookupZone")),
                    "ds_integrated": bool(item.get("IsDsIntegrated")),
                }
            )
        return sorted(zones, key=lambda z: z["name"].lower())

    def _ad_list_records(self, zone: str) -> list[dict[str, Any]]:
        script = (
            "Import-Module DnsServer\n"
            "$recs = Get-DnsServerResourceRecord -ZoneName $env:NM_DNS_ZONE\n"
            "$res = foreach ($r in $recs) {\n"
            "  $rd = $r.RecordData\n"
            "  $val = ''\n"
            "  if ($rd.IPv4Address) { $val = $rd.IPv4Address.IPAddressToString }\n"
            "  elseif ($rd.IPv6Address) { $val = $rd.IPv6Address.IPAddressToString }\n"
            "  elseif ($rd.HostNameAlias) { $val = $rd.HostNameAlias }\n"
            "  elseif ($rd.PtrDomainName) { $val = $rd.PtrDomainName }\n"
            "  elseif ($rd.DomainName) { $val = \"$($rd.Priority) $($rd.Weight) $($rd.Port) $($rd.DomainName)\" }\n"
            "  elseif ($rd.NameServer) { $val = $rd.NameServer }\n"
            "  elseif ($rd.MailExchange) { $val = \"$($rd.Preference) $($rd.MailExchange)\" }\n"
            "  elseif ($rd.DescriptiveText) { $val = $rd.DescriptiveText }\n"
            "  elseif ($rd.PrimaryServer) { $val = $rd.PrimaryServer }\n"
            "  [PSCustomObject]@{\n"
            "    name = $r.HostName\n"
            "    type = $r.RecordType\n"
            "    ttl  = [int]$r.TimeToLive.TotalSeconds\n"
            "    value = [string]$val\n"
            "  }\n"
            "}\n"
            "@($res) | ConvertTo-Json -Depth 4 -Compress\n"
        )
        raw = self._run_ad_powershell(script, extra_env={"NM_DNS_ZONE": zone})
        rows = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
        records: list[dict[str, Any]] = []
        for item in rows:
            if not isinstance(item, dict):
                continue
            records.append(
                {
                    "name": str(item.get("name") or "@"),
                    "type": str(item.get("type") or ""),
                    "ttl": int(item.get("ttl") or 3600),
                    "value": str(item.get("value") or ""),
                }
            )
        return records

    @staticmethod
    def _ad_relative_name(zone: str, name: str) -> str:
        """Strip a redundant .<zone> suffix so AD DNS doesn't double-append the zone name."""
        z = zone.strip().rstrip(".")
        n = name.strip().rstrip(".")
        if not n or n == "@":
            return "@"
        if z:
            if n.lower() == z.lower():
                return "@"
            suffix = f".{z.lower()}"
            if n.lower().endswith(suffix) and len(n) > len(suffix):
                return n[: -len(suffix)]
        return n

    def _ad_add_record(
        self,
        zone: str,
        name: str,
        rtype: str,
        value: str,
        ttl: int,
        create_ptr: bool,
    ) -> None:
        rel_name = self._ad_relative_name(zone, name)
        extra: dict[str, str] = {
            "NM_DNS_ZONE": zone,
            "NM_DNS_NAME": rel_name,
            "NM_DNS_TYPE": rtype,
            "NM_DNS_VALUE": value,
            "NM_DNS_TTL": str(ttl),
            "NM_DNS_PTR": "1" if create_ptr else "0",
        }
        if rtype == "MX":
            pref, mx = _parse_mx_value(value)
            extra["NM_DNS_PREF"] = str(pref)
            extra["NM_DNS_MX"] = mx
        elif rtype == "SRV":
            pri, wt, port, target = _parse_srv_value(value)
            extra["NM_DNS_PRI"] = str(pri)
            extra["NM_DNS_WT"] = str(wt)
            extra["NM_DNS_PORT"] = str(port)
            extra["NM_DNS_SRV_TARGET"] = target

        script = (
            "Import-Module DnsServer\n"
            "$ttlSpan = New-TimeSpan -Seconds ([int]$env:NM_DNS_TTL)\n"
            "switch ($env:NM_DNS_TYPE) {\n"
            "  'A' {\n"
            "    $existingA = @(Get-DnsServerResourceRecord -ZoneName $env:NM_DNS_ZONE -Name $env:NM_DNS_NAME -RRType 'A' -ErrorAction SilentlyContinue | Where-Object { $_.RecordData.IPv4Address.IPAddressToString -eq $env:NM_DNS_VALUE })\n"
            "    if ($existingA.Count -eq 0) {\n"
            "      Add-DnsServerResourceRecordA -ZoneName $env:NM_DNS_ZONE -Name $env:NM_DNS_NAME -IPv4Address $env:NM_DNS_VALUE -TimeToLive $ttlSpan\n"
            "    }\n"
            "    if ($env:NM_DNS_PTR -eq '1') {\n"
            "      $oct = $env:NM_DNS_VALUE.Split('.')\n"
            "      if ($oct.Count -eq 4) {\n"
            "        $fqdn = if ($env:NM_DNS_NAME -eq '@') { \"$($env:NM_DNS_ZONE).\" } else { \"$($env:NM_DNS_NAME).$($env:NM_DNS_ZONE).\" }\n"
            "        $rev24 = \"$($oct[2]).$($oct[1]).$($oct[0]).in-addr.arpa\"\n"
            "        $rev16 = \"$($oct[1]).$($oct[0]).in-addr.arpa\"\n"
            "        $zones = @(Get-DnsServerZone -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ZoneName)\n"
            "        if ($zones -contains $rev24) {\n"
            "          $exPtr = @(Get-DnsServerResourceRecord -ZoneName $rev24 -Name $oct[3] -RRType 'PTR' -ErrorAction SilentlyContinue | Where-Object { $_.RecordData.PtrDomainName -ieq $fqdn })\n"
            "          if ($exPtr.Count -eq 0) { Add-DnsServerResourceRecordPtr -ZoneName $rev24 -Name $oct[3] -PtrDomainName $fqdn -TimeToLive $ttlSpan }\n"
            "        } elseif ($zones -contains $rev16) {\n"
            "          $ptrName16 = \"$($oct[3]).$($oct[2])\"\n"
            "          $exPtr = @(Get-DnsServerResourceRecord -ZoneName $rev16 -Name $ptrName16 -RRType 'PTR' -ErrorAction SilentlyContinue | Where-Object { $_.RecordData.PtrDomainName -ieq $fqdn })\n"
            "          if ($exPtr.Count -eq 0) { Add-DnsServerResourceRecordPtr -ZoneName $rev16 -Name $ptrName16 -PtrDomainName $fqdn -TimeToLive $ttlSpan }\n"
            "        }\n"
            "      }\n"
            "    }\n"
            "  }\n"
            "  'AAAA' { Add-DnsServerResourceRecordAAAA -ZoneName $env:NM_DNS_ZONE -Name $env:NM_DNS_NAME -IPv6Address $env:NM_DNS_VALUE -TimeToLive $ttlSpan }\n"
            "  'CNAME' { Add-DnsServerResourceRecordCName -ZoneName $env:NM_DNS_ZONE -Name $env:NM_DNS_NAME -HostNameAlias $env:NM_DNS_VALUE -TimeToLive $ttlSpan }\n"
            "  'PTR' { Add-DnsServerResourceRecordPtr -ZoneName $env:NM_DNS_ZONE -Name $env:NM_DNS_NAME -PtrDomainName $env:NM_DNS_VALUE -TimeToLive $ttlSpan }\n"
            "  'TXT' { Add-DnsServerResourceRecord -ZoneName $env:NM_DNS_ZONE -Name $env:NM_DNS_NAME -Txt -DescriptiveText $env:NM_DNS_VALUE -TimeToLive $ttlSpan }\n"
            "  'NS' { Add-DnsServerResourceRecord -ZoneName $env:NM_DNS_ZONE -Name $env:NM_DNS_NAME -NS -NameServer $env:NM_DNS_VALUE -TimeToLive $ttlSpan }\n"
            "  'MX' { Add-DnsServerResourceRecordMX -ZoneName $env:NM_DNS_ZONE -Name $env:NM_DNS_NAME -Preference ([uint16]$env:NM_DNS_PREF) -MailExchange $env:NM_DNS_MX -TimeToLive $ttlSpan }\n"
            "  'SRV' { Add-DnsServerResourceRecord -ZoneName $env:NM_DNS_ZONE -Name $env:NM_DNS_NAME -Srv -Priority ([uint16]$env:NM_DNS_PRI) -Weight ([uint16]$env:NM_DNS_WT) -Port ([uint16]$env:NM_DNS_PORT) -DomainName $env:NM_DNS_SRV_TARGET -TimeToLive $ttlSpan }\n"
            "  default { throw \"Unsupported AD record type: $($env:NM_DNS_TYPE)\" }\n"
            "}\n"
            "'{\"ok\":true}'\n"
        )
        self._run_ad_powershell(script, extra_env=extra)

    def _ad_delete_record(self, zone: str, name: str, rtype: str, value: str) -> None:
        rel_name = self._ad_relative_name(zone, name)
        script = (
            "Import-Module DnsServer\n"
            "$targetName = $env:NM_DNS_NAME\n"
            "if ($env:NM_DNS_RAW_NAME -and $env:NM_DNS_RAW_NAME -ne $targetName) {\n"
            "  $rawCheck = @(Get-DnsServerResourceRecord -ZoneName $env:NM_DNS_ZONE -Name $env:NM_DNS_RAW_NAME -RRType $env:NM_DNS_TYPE -ErrorAction SilentlyContinue)\n"
            "  if ($rawCheck.Count -gt 0) { $targetName = $env:NM_DNS_RAW_NAME }\n"
            "}\n"
            "if ($env:NM_DNS_TYPE -in @('MX','SRV')) {\n"
            "  $recs = @(Get-DnsServerResourceRecord -ZoneName $env:NM_DNS_ZONE -Name $targetName -RRType $env:NM_DNS_TYPE)\n"
            "  $match = $recs | Where-Object {\n"
            "    $rd = $_.RecordData\n"
            "    if ($rd.MailExchange) { \"$($rd.Preference) $($rd.MailExchange)\" -eq $env:NM_DNS_VALUE }\n"
            "    elseif ($rd.DomainName) { \"$($rd.Priority) $($rd.Weight) $($rd.Port) $($rd.DomainName)\" -eq $env:NM_DNS_VALUE }\n"
            "    else { $false }\n"
            "  } | Select-Object -First 1\n"
            "  if (-not $match) { throw \"Matching $($env:NM_DNS_TYPE) record not found.\" }\n"
            "  Remove-DnsServerResourceRecord -ZoneName $env:NM_DNS_ZONE -InputObject $match -Force\n"
            "} else {\n"
            "  Remove-DnsServerResourceRecord -ZoneName $env:NM_DNS_ZONE -Name $targetName -RRType $env:NM_DNS_TYPE -RecordData $env:NM_DNS_VALUE -Force\n"
            "}\n"
            "'{\"ok\":true}'\n"
        )
        self._run_ad_powershell(
            script,
            extra_env={
                "NM_DNS_ZONE": zone,
                "NM_DNS_NAME": rel_name,
                "NM_DNS_RAW_NAME": name.strip().rstrip("."),
                "NM_DNS_TYPE": rtype,
                "NM_DNS_VALUE": value,
            },
        )

    def _ad_create_zone(self, zone_name: str, network_id: str) -> None:
        if network_id:
            script = (
                "Import-Module DnsServer\n"
                "Add-DnsServerPrimaryZone -NetworkId $env:NM_DNS_NET -ReplicationScope Domain\n"
                "'{\"ok\":true}'\n"
            )
            self._run_ad_powershell(script, extra_env={"NM_DNS_NET": network_id})
        else:
            script = (
                "Import-Module DnsServer\n"
                "Add-DnsServerPrimaryZone -Name $env:NM_DNS_ZONE -ReplicationScope Domain\n"
                "'{\"ok\":true}'\n"
            )
            self._run_ad_powershell(script, extra_env={"NM_DNS_ZONE": zone_name})

    # ------------------------------------------------------------------
    # PowerDNS Authoritative REST API v1
    # ------------------------------------------------------------------

    def _pdns_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.config.api_key:
            headers["X-API-Key"] = self.config.api_key
        return headers

    def _pdns_auth(self) -> tuple[str, str] | None:
        if self.config.username and self.config.password:
            return (self.config.username, self.config.password)
        return None

    def _pdns_list_zones(self) -> list[dict[str, Any]]:
        url = f"{self.config.base_url(8081)}/api/v1/servers/localhost/zones"
        resp = self._session.get(
            url,
            headers=self._pdns_headers(),
            auth=self._pdns_auth(),
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not resp.ok:
            raise DnsApiError(f"PowerDNS HTTP {resp.status_code}: {resp.text[:200]}")
        data = resp.json()
        if not isinstance(data, list):
            return []
        zones: list[dict[str, Any]] = []
        for z in data:
            name = str(z.get("name") or "").rstrip(".")
            if name:
                zones.append(
                    {
                        "name": name,
                        "type": str(z.get("kind") or "Native"),
                        "is_reverse": "in-addr.arpa" in name.lower(),
                    }
                )
        return sorted(zones, key=lambda item: item["name"].lower())

    def _pdns_fetch_zone(self, zone: str) -> dict[str, Any]:
        zid = quote(f"{zone.rstrip('.')}.", safe="")
        url = f"{self.config.base_url(8081)}/api/v1/servers/localhost/zones/{zid}"
        resp = self._session.get(
            url,
            headers=self._pdns_headers(),
            auth=self._pdns_auth(),
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not resp.ok:
            raise DnsApiError(f"PowerDNS HTTP {resp.status_code}: {resp.text[:200]}")
        return resp.json()

    def _pdns_list_records(self, zone: str) -> list[dict[str, Any]]:
        zdata = self._pdns_fetch_zone(zone)
        records: list[dict[str, Any]] = []
        for rrset in zdata.get("rrsets", []) or []:
            rname = _short_record_name(str(rrset.get("name") or ""), zone)
            rtype = str(rrset.get("type") or "")
            ttl = int(rrset.get("ttl") or 3600)
            for rec in rrset.get("records", []) or []:
                content = str(rec.get("content") or "")
                if rtype == "TXT" and len(content) >= 2 and content.startswith('"') and content.endswith('"'):
                    content = content[1:-1]
                records.append({"name": rname, "type": rtype, "ttl": ttl, "value": content})
        return records

    def _pdns_mutate_record(
        self,
        zone: str,
        name: str,
        rtype: str,
        value: str,
        ttl: int,
        remove: bool,
    ) -> None:
        fqdn = _canon_fqdn(name, zone)
        pdns_content = f'"{value}"' if rtype == "TXT" and not value.startswith('"') else value
        zdata = self._pdns_fetch_zone(zone)
        existing_records: list[dict[str, Any]] = []
        for rrset in zdata.get("rrsets", []) or []:
            if str(rrset.get("name") or "").lower() == fqdn.lower() and str(rrset.get("type") or "").upper() == rtype:
                existing_records = list(rrset.get("records") or [])
                break

        if remove:
            new_records = [
                r for r in existing_records if str(r.get("content") or "").strip() != pdns_content
            ]
            rrset_payload: dict[str, Any] = {
                "name": fqdn,
                "type": rtype,
                "changetype": "DELETE" if not new_records else "REPLACE",
            }
            if new_records:
                rrset_payload["ttl"] = ttl
                rrset_payload["records"] = new_records
        else:
            new_records = list(existing_records)
            if not any(str(r.get("content") or "").strip() == pdns_content for r in new_records):
                new_records.append({"content": pdns_content, "disabled": False})
            rrset_payload = {
                "name": fqdn,
                "type": rtype,
                "ttl": ttl,
                "changetype": "REPLACE",
                "records": new_records,
            }

        zid = quote(f"{zone.rstrip('.')}.", safe="")
        url = f"{self.config.base_url(8081)}/api/v1/servers/localhost/zones/{zid}"
        resp = self._session.patch(
            url,
            headers=self._pdns_headers(),
            auth=self._pdns_auth(),
            json={"rrsets": [rrset_payload]},
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not resp.ok:
            raise DnsApiError(f"PowerDNS HTTP {resp.status_code}: {resp.text[:200]}")

    def _pdns_create_zone(self, zone: str) -> None:
        if not zone:
            raise DnsApiError("PowerDNS requires a zone name (e.g. 0.200.10.in-addr.arpa).")
        url = f"{self.config.base_url(8081)}/api/v1/servers/localhost/zones"
        resp = self._session.post(
            url,
            headers=self._pdns_headers(),
            auth=self._pdns_auth(),
            json={"name": f"{zone.rstrip('.')}.", "kind": "Native", "nameservers": []},
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not resp.ok:
            raise DnsApiError(f"PowerDNS HTTP {resp.status_code}: {resp.text[:200]}")

    # ------------------------------------------------------------------
    # Technitium DNS HTTP API
    # ------------------------------------------------------------------

    def _tech_token(self) -> str:
        if self._technitium_token:
            return self._technitium_token
        if not (self.config.username and self.config.password):
            raise DnsApiError(
                "Missing Technitium DNS credentials (set DNS_USERNAME / DNS_PASSWORD or DNS_API_KEY)."
            )
        url = f"{self.config.base_url(5380)}/api/user/login"
        resp = self._session.post(
            url,
            data={"user": self.config.username, "pass": self.config.password},
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not resp.ok:
            raise DnsApiError(f"Technitium login HTTP {resp.status_code}")
        payload = resp.json()
        if payload.get("status") != "ok" or not payload.get("token"):
            raise DnsApiError(payload.get("errorMessage") or "Technitium login failed.")
        self._technitium_token = str(payload["token"])
        return self._technitium_token

    def _tech_get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        token = self._tech_token()
        url = f"{self.config.base_url(5380)}{path}"
        query = {"token": token, **(params or {})}
        resp = self._session.get(
            url,
            params=query,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not resp.ok:
            raise DnsApiError(f"Technitium HTTP {resp.status_code}")
        payload = resp.json()
        if payload.get("status") != "ok":
            raise DnsApiError(payload.get("errorMessage") or "Technitium API error")
        return payload.get("response", {}) or {}

    def _tech_list_zones(self) -> list[dict[str, Any]]:
        data = self._tech_get("/api/zones/list")
        zones: list[dict[str, Any]] = []
        for z in data.get("zones", []) or []:
            zname = str(z.get("name") or "").strip()
            if zname:
                zones.append(
                    {
                        "name": zname,
                        "type": str(z.get("type") or "Primary"),
                        "is_reverse": "in-addr.arpa" in zname.lower(),
                    }
                )
        return sorted(zones, key=lambda item: item["name"].lower())

    def _tech_list_records(self, zone: str) -> list[dict[str, Any]]:
        data = self._tech_get(
            "/api/zones/records/get",
            {"domain": zone, "zone": zone, "listZone": "true"},
        )
        records: list[dict[str, Any]] = []
        for rec in data.get("records", []) or []:
            rdata = rec.get("rData") or {}
            rtype = str(rec.get("type") or "")
            if rtype == "MX" and rdata.get("exchange"):
                val = f"{rdata.get('preference', 10)} {rdata.get('exchange')}"
            elif rtype == "SRV" and rdata.get("target"):
                val = f"{rdata.get('priority', 0)} {rdata.get('weight', 0)} {rdata.get('port', 0)} {rdata.get('target')}"
            else:
                val = (
                    rdata.get("ipAddress")
                    or rdata.get("cname")
                    or rdata.get("ptrName")
                    or rdata.get("text")
                    or rdata.get("nameServer")
                    or rdata.get("exchange")
                    or ""
                )
            records.append(
                {
                    "name": _short_record_name(str(rec.get("name") or zone), zone),
                    "type": rtype,
                    "ttl": int(rec.get("ttl") or 3600),
                    "value": str(val),
                }
            )
        return records

    def _tech_create_zone(self, zone: str) -> None:
        if not zone:
            raise DnsApiError("Technitium requires a zone name (e.g. 0.200.10.in-addr.arpa).")
        self._tech_get("/api/zones/create", {"zone": zone, "type": "Primary"})

    def _tech_add_record(
        self,
        zone: str,
        name: str,
        rtype: str,
        value: str,
        ttl: int,
        create_ptr: bool,
    ) -> None:
        fqdn = _canon_fqdn(name, zone).rstrip(".")
        params: dict[str, Any] = {
            "domain": fqdn,
            "zone": zone,
            "type": rtype,
            "ttl": ttl,
        }
        if rtype in ("A", "AAAA"):
            params["ipAddress"] = value
            if create_ptr and rtype == "A":
                params["ptr"] = "true"
        elif rtype == "CNAME":
            params["cname"] = value
        elif rtype == "PTR":
            params["ptrName"] = value
        elif rtype == "TXT":
            params["text"] = value
        elif rtype == "NS":
            params["nameServer"] = value
        elif rtype == "MX":
            pref, mx = _parse_mx_value(value)
            params["preference"] = pref
            params["exchange"] = mx
        elif rtype == "SRV":
            pri, wt, port, target = _parse_srv_value(value)
            params["priority"] = pri
            params["weight"] = wt
            params["port"] = port
            params["target"] = target
        self._tech_get("/api/zones/records/add", params)

    def _tech_delete_record(self, zone: str, name: str, rtype: str, value: str) -> None:
        fqdn = _canon_fqdn(name, zone).rstrip(".")
        params: dict[str, Any] = {"domain": fqdn, "zone": zone, "type": rtype}
        if rtype in ("A", "AAAA"):
            params["ipAddress"] = value
        elif rtype == "CNAME":
            params["cname"] = value
        elif rtype == "PTR":
            params["ptrName"] = value
        elif rtype == "TXT":
            params["text"] = value
        elif rtype == "NS":
            params["nameServer"] = value
        elif rtype == "MX":
            pref, mx = _parse_mx_value(value)
            params["preference"] = pref
            params["exchange"] = mx
        elif rtype == "SRV":
            pri, wt, port, target = _parse_srv_value(value)
            params["priority"] = pri
            params["weight"] = wt
            params["port"] = port
            params["target"] = target
        self._tech_get("/api/zones/records/delete", params)

    # ------------------------------------------------------------------
    # BIND9 / Linux RFC 2136 (nsupdate)
    # ------------------------------------------------------------------

    def _bind_nsupdate(
        self,
        zone: str,
        name: str,
        rtype: str,
        value: str,
        ttl: int,
        remove: bool,
    ) -> None:
        nsupdate_bin = shutil.which("nsupdate")
        if not nsupdate_bin:
            raise DnsApiError(
                "BIND RFC 2136 requires 'nsupdate' on PATH. On Linux install dnsutils/bind-utils, "
                "or select PowerDNS / Technitium / Active Directory."
            )
        host = _validate_dns_token(self.config.host, "DNS server host")
        fqdn = _canon_fqdn(name, zone)
        key_name = (self.config.tsig_key_name or self.config.username).strip()
        key_secret = (self.config.api_key or self.config.password).strip()

        lines: list[str] = [f"server {host}" + (f" {self.config.port}" if self.config.port else "")]
        if key_name and key_secret:
            lines.append(f"key hmac-sha256:{key_name} {key_secret}")
        lines.append(f"zone {zone.rstrip('.')}.")
        val_token = f'"{value}"' if rtype == "TXT" and not value.startswith('"') else value
        if remove:
            lines.append(f"update delete {fqdn} {rtype} {val_token}")
        else:
            lines.append(f"update add {fqdn} {ttl} {rtype} {val_token}")
        lines.append("send")

        proc = subprocess.run(
            [nsupdate_bin],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            timeout=self.config.timeout,
            check=False,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "nsupdate failed").strip()
            raise DnsApiError(f"BIND nsupdate failed: {err}")
