from dataclasses import dataclass

import httpx


class CloudflareError(RuntimeError):
    pass


@dataclass(frozen=True)
class CloudflareList:
    id: str
    name: str


class CloudflareClient:
    def __init__(self, api_token: str, account_id: str) -> None:
        if not api_token:
            raise ValueError("CLOUDFLARE_API_TOKEN is required")
        if not account_id:
            raise ValueError("CLOUDFLARE_ACCOUNT_ID is required")
        self.account_id = account_id
        self.client = httpx.AsyncClient(
            base_url="https://api.cloudflare.com/client/v4",
            headers={
                "Authorization": f"Bearer {api_token}",
                "Content-Type": "application/json",
            },
            timeout=20.0,
        )

    async def close(self) -> None:
        await self.client.aclose()

    async def _request(self, method: str, url: str, **kwargs) -> dict:
        response = await self.client.request(method, url, **kwargs)
        response.raise_for_status()
        data = response.json()
        if not data.get("success", False):
            errors = data.get("errors") or []
            raise CloudflareError(f"Cloudflare API error: {errors}")
        return data

    async def get_list_by_name(self, name: str) -> CloudflareList:
        data = await self._request("GET", f"/accounts/{self.account_id}/rules/lists")
        for item in data.get("result", []):
            if item.get("name") == name:
                return CloudflareList(id=item["id"], name=item["name"])
        raise CloudflareError(f"Cloudflare list not found: {name}")

    async def verify_token(self) -> dict:
        return await self._request("GET", "/user/tokens/verify")

    async def ensure_ip_list(self, name: str, description: str = "SMS allowlist") -> CloudflareList:
        try:
            return await self.get_list_by_name(name)
        except CloudflareError:
            data = await self._request(
                "POST",
                f"/accounts/{self.account_id}/rules/lists",
                json={
                    "name": name,
                    "description": description,
                    "kind": "ip",
                },
            )
            result = data.get("result") or {}
            return CloudflareList(id=result["id"], name=result["name"])

    async def list_zones(self) -> list[dict]:
        page = 1
        zones: list[dict] = []
        while True:
            data = await self._request("GET", "/zones", params={"per_page": 50, "page": page})
            zones.extend(data.get("result", []))
            info = data.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1):
                return zones
            page += 1

    async def zone_for_hostname(self, hostname: str) -> dict:
        hostname = hostname.rstrip(".").lower()
        matches = [
            zone
            for zone in await self.list_zones()
            if hostname == zone.get("name") or hostname.endswith("." + str(zone.get("name")))
        ]
        if not matches:
            raise CloudflareError(f"no readable Cloudflare zone found for {hostname}")
        return sorted(matches, key=lambda zone: len(str(zone.get("name"))), reverse=True)[0]

    async def ensure_waf_block_rule(
        self,
        *,
        hostname: str,
        list_name: str,
        allow_page_url: str,
    ) -> tuple[str, str, str | None]:
        zone = await self.zone_for_hostname(hostname)
        zone_id = zone["id"]
        rule = waf_rule(hostname=hostname, list_name=list_name, allow_page_url=allow_page_url)
        entrypoint_url = f"/zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint"

        try:
            ruleset_data = await self._request("GET", entrypoint_url)
            ruleset = ruleset_data["result"]
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise
            created = await self._request(
                "POST",
                f"/zones/{zone_id}/rulesets",
                json={
                    "name": "default",
                    "kind": "zone",
                    "phase": "http_request_firewall_custom",
                    "rules": [rule],
                },
            )
            result = created["result"]
            created_rule_id = (result.get("rules") or [{}])[0].get("id")
            return zone_id, result["id"], created_rule_id

        rules = list(ruleset.get("rules") or [])
        marker = rule["description"]
        rule_id = None
        updated_rules = []
        found = False
        for existing in rules:
            if existing.get("description") == marker:
                merged = {**existing, **rule}
                rule_id = existing.get("id")
                updated_rules.append(merged)
                found = True
            else:
                updated_rules.append(existing)
        if not found:
            updated_rules.append(rule)

        updated = await self._request(
            "PUT",
            f"/zones/{zone_id}/rulesets/{ruleset['id']}",
            json={
                "name": ruleset.get("name", "default"),
                "kind": ruleset.get("kind", "zone"),
                "phase": "http_request_firewall_custom",
                "rules": updated_rules,
            },
        )
        result = updated["result"]
        for updated_rule in result.get("rules") or []:
            if updated_rule.get("description") == marker:
                rule_id = updated_rule.get("id")
                break
        return zone_id, result["id"], rule_id

    async def find_ip_item_id(self, list_id: str, ip: str) -> str | None:
        page = 1
        while True:
            data = await self._request(
                "GET",
                f"/accounts/{self.account_id}/rules/lists/{list_id}/items",
                params={"per_page": 1000, "page": page},
            )
            for item in data.get("result", []):
                if item.get("ip") == ip:
                    return item.get("id")

            info = data.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1):
                return None
            page += 1

    async def add_ip(self, *, list_name: str, ip: str, comment: str) -> str | None:
        cf_list = await self.get_list_by_name(list_name)
        existing = await self.find_ip_item_id(cf_list.id, ip)
        if existing:
            return existing

        data = await self._request(
            "POST",
            f"/accounts/{self.account_id}/rules/lists/{cf_list.id}/items",
            json=[{"ip": ip, "comment": comment[:500]}],
        )

        result = data.get("result")
        if isinstance(result, list) and result:
            return result[0].get("id")
        return None

    async def remove_ip(self, *, list_name: str, ip: str, list_item_id: str | None = None) -> None:
        cf_list = await self.get_list_by_name(list_name)
        item_id = list_item_id or await self.find_ip_item_id(cf_list.id, ip)
        if not item_id:
            return

        await self._request(
            "DELETE",
            f"/accounts/{self.account_id}/rules/lists/{cf_list.id}/items",
            json={"items": [{"id": item_id}]},
        )


def waf_rule(*, hostname: str, list_name: str, allow_page_url: str) -> dict:
    safe_host = hostname.rstrip(".").lower()
    body = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Access required</title></head>"
        "<body style='font-family:system-ui;background:#0f1115;color:#fff;padding:40px'>"
        "<h1>Access required</h1>"
        f"<p>Your IP is not allowed for {safe_host} yet.</p>"
        f"<p><a style='color:#00c8f0' href='{allow_page_url}'>Open allow.upbyte.de</a></p>"
        "</body></html>"
    )
    return {
        "action": "block",
        "description": f"sms-allow:{safe_host}",
        "enabled": True,
        "expression": f'(http.host eq "{safe_host}" and not ip.src in ${list_name})',
        "action_parameters": {
            "response": {
                "status_code": 403,
                "content_type": "text/html",
                "content": body,
            }
        },
    }
