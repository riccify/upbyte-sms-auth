import pytest

from app.cloudflare import CloudflareClient, waf_rule


class FakeResponse:
    def __init__(self, payload: dict) -> None:
        self.payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return self.payload


class FakeHttpClient:
    def __init__(self) -> None:
        self.calls = []

    async def request(self, method: str, url: str, **kwargs):
        self.calls.append((method, url, kwargs))
        if url.endswith("/rules/lists"):
            return FakeResponse(
                {
                    "success": True,
                    "result": [{"id": "list-id", "name": "allow_upbyte"}],
                }
            )
        if url.endswith("/rules/lists/list-id/items"):
            return FakeResponse(
                {
                    "success": True,
                    "result": [],
                    "result_info": {"total_pages": 1},
                }
            )
        return FakeResponse({"success": True, "result": {"operation_id": "op-id"}})


@pytest.mark.anyio
async def test_remove_ip_uses_bulk_delete_payload() -> None:
    client = CloudflareClient("token", "account-id")
    fake = FakeHttpClient()
    client.client = fake

    await client.remove_ip(list_name="allow_upbyte", ip="192.0.2.123", list_item_id="item-id")

    method, url, kwargs = fake.calls[-1]
    assert method == "DELETE"
    assert url == "/accounts/account-id/rules/lists/list-id/items"
    assert kwargs["json"] == {"items": [{"id": "item-id"}]}


@pytest.mark.anyio
async def test_find_ip_uses_cloudflare_safe_page_size() -> None:
    client = CloudflareClient("token", "account-id")
    fake = FakeHttpClient()
    client.client = fake

    await client.find_ip_item_id("list-id", "192.0.2.123")

    _, _, kwargs = fake.calls[-1]
    assert kwargs["params"]["per_page"] == 100


def test_waf_rule_does_not_use_custom_response() -> None:
    rule = waf_rule(hostname="gitea.upbyte.de", list_name="allow_upbyte")

    assert rule["action"] == "block"
    assert "action_parameters" not in rule
    assert rule["expression"] == '(http.host eq "gitea.upbyte.de" and not ip.src in $allow_upbyte)'
