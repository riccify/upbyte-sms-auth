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
