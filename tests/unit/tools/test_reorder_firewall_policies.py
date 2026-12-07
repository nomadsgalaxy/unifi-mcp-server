"""Mock tests for reorder_firewall_policies (Integration API ordering endpoint)."""

import copy
from typing import Any
from unittest.mock import patch

import pytest

from src.config.config import Settings
from src.tools.firewall_policies import ConcurrentChangeError, reorder_firewall_policies
from src.utils import APIError

SITE = "88f7af54-98f8-306a-a1c7-c9349722b1f6"
VPN = "990dcd07-9cd4-4f8a-8a89-f4f36f4dcdee"
LAN = "5794a2bf-8d68-44c1-9274-a866f24b369b"
BASE = f"/proxy/network/integration/v1/sites/{SITE}/firewall/policies"
A, B, C, D = (
    "aaaaaaaa-0000-0000-0000-000000000001",
    "bbbbbbbb-0000-0000-0000-000000000002",
    "cccccccc-0000-0000-0000-000000000003",
    "dddddddd-0000-0000-0000-000000000004",
)
OTHER = "eeeeeeee-0000-0000-0000-000000000005"  # same controller, LAN->VPN pair


def policy(pid: str, index: int, action: str, src: str = VPN, dst: str = VPN) -> dict[str, Any]:
    return {
        "id": pid,
        "name": f"policy {pid[:4]}",
        "enabled": True,
        "index": index,
        "action": {"type": action},
        "source": {"zoneId": src},
        "destination": {"zoneId": dst},
        "metadata": {"origin": "USER_DEFINED"},
    }


class FakeController:
    """Stands in for UniFiClient: serves ordering + policies, applies PUT ordering."""

    def __init__(self) -> None:
        self.before = [A, B, C, D]
        self.after: list[str] = []
        self.policies = {
            A: policy(A, 10000, "BLOCK"),
            B: policy(B, 10001, "ALLOW"),
            C: policy(C, 10002, "BLOCK"),
            D: policy(D, 10003, "ALLOW"),
            OTHER: policy(OTHER, 10000, "ALLOW", src=LAN),
        }
        self.puts: list[tuple[str, Any, Any]] = []
        self.gets = 0
        self.on_get = None  # hook(fake, n_get) for concurrency tests
        self.put_error: Exception | None = None
        self.is_authenticated = True

    async def __aenter__(self) -> "FakeController":
        return self

    async def __aexit__(self, *a: Any) -> None:
        return None

    async def authenticate(self) -> None:
        return None

    async def resolve_site_id(self, site: str) -> str:
        return SITE

    async def get(self, endpoint: str, params: dict | None = None) -> Any:
        self.gets += 1
        if self.on_get:
            self.on_get(self, self.gets)
        if endpoint == f"{BASE}/ordering":
            assert params == {"sourceFirewallZoneId": VPN, "destinationFirewallZoneId": VPN}
            return {
                "orderedFirewallPolicyIds": {
                    "beforeSystemDefined": list(self.before),
                    "afterSystemDefined": list(self.after),
                }
            }
        pid = endpoint.rsplit("/", 1)[1]
        return copy.deepcopy(self.policies[pid])

    async def put(
        self, endpoint: str, json_data: dict, params: dict | None = None, retry: bool = True
    ) -> Any:
        assert retry is False, "the reorder PUT must not be retried"
        self.puts.append((endpoint, json_data, params))
        if self.put_error:
            raise self.put_error
        order = json_data["orderedFirewallPolicyIds"]
        self.before, self.after = list(order["beforeSystemDefined"]), list(
            order["afterSystemDefined"]
        )
        for n, pid in enumerate(self.before):
            self.policies[pid]["index"] = 10000 + n
        return json_data


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setenv("UNIFI_API_KEY", "test-api-key")
    monkeypatch.setenv("UNIFI_API_TYPE", "local")
    monkeypatch.setenv("UNIFI_LOCAL_HOST", "192.168.2.1")
    return Settings()


@pytest.fixture
def fake():
    f = FakeController()
    with (
        patch("src.tools.firewall_policies.UniFiClient", return_value=f),
        patch("src.tools.firewall_policies.log_audit"),
    ):
        yield f


async def run(settings: Settings, ids: list[str], **kw: Any) -> dict:
    return await reorder_firewall_policies(VPN, VPN, ids, settings=settings, **kw)


async def test_happy_path_single_put_and_readback(settings, fake):
    result = await run(settings, [A, B, D, C], confirm=True)
    assert result["status"] == "success"
    assert len(fake.puts) == 1
    endpoint, body, params = fake.puts[0]
    assert endpoint == f"{BASE}/ordering"
    assert params == {"sourceFirewallZoneId": VPN, "destinationFirewallZoneId": VPN}
    assert body == {
        "orderedFirewallPolicyIds": {"beforeSystemDefined": [A, B, D, C], "afterSystemDefined": []}
    }
    assert [r["id"] for r in result["readback_order"]] == [A, B, D, C]
    assert [r["action"] for r in result["readback_order"]] == ["BLOCK", "ALLOW", "ALLOW", "BLOCK"]


async def test_dry_run_makes_no_write(settings, fake):
    result = await run(settings, [A, B, D, C], dry_run=True)
    assert result["status"] == "dry_run"
    assert fake.puts == []
    assert [r["id"] for r in result["current_order"]] == [A, B, C, D]
    assert [r["id"] for r in result["new_order"]] == [A, B, D, C]


async def test_write_requires_confirm(settings, fake):
    with pytest.raises(ValueError, match="confirm=True"):
        await run(settings, [A, B, D, C])
    assert fake.puts == [] and fake.gets == 0


@pytest.mark.parametrize(
    "ids,needle",
    [
        ([A, B, D, C, C], "duplicates=['cccc"),
        ([A, B, D], "missing=['cccc"),
        (
            [A, B, D, C, "ffffffff-0000-0000-0000-000000000009"],
            "not_in_this_pair=['ffff",
        ),
        ([A, B, D, C, OTHER], "not_in_this_pair=['eeee"),  # cross-zone ID
        ([A, B, D, OTHER], "missing=['cccc"),  # swapping in a cross-zone ID
    ],
)
async def test_rejects_bad_id_sets(settings, fake, ids, needle):
    with pytest.raises(ValueError) as exc:
        await run(settings, ids, confirm=True)
    assert needle in str(exc.value)
    assert fake.puts == []


async def test_after_system_defined_list_kept_by_default(settings, fake):
    fake.before, fake.after = [A, B, C], [D]
    result = await run(settings, [B, A, C], confirm=True)
    assert fake.puts[0][1]["orderedFirewallPolicyIds"] == {
        "beforeSystemDefined": [B, A, C],
        "afterSystemDefined": [D],
    }
    assert result["status"] == "success"


async def test_after_system_defined_list_can_be_reordered(settings, fake):
    fake.before, fake.after = [A, B, C], [D]
    with pytest.raises(ValueError, match="duplicates=\\['dddd"):
        await run(settings, [A, B, D, C], confirm=True)  # D still in the default after list
    result = await run(settings, [A, B, D, C], after_system_defined_ids=[], confirm=True)
    assert fake.puts[0][1]["orderedFirewallPolicyIds"] == {
        "beforeSystemDefined": [A, B, D, C],
        "afterSystemDefined": [],
    }
    assert result["status"] == "success"


async def test_dry_run_wins_over_confirm(settings, fake):
    result = await run(settings, [A, B, D, C], dry_run=True, confirm=True)
    assert result["status"] == "dry_run" and fake.puts == []


async def test_no_change_does_not_write(settings, fake):
    result = await run(settings, [A, B, C, D], confirm=True)
    assert result["status"] == "no_change" and fake.puts == []


@pytest.mark.parametrize(
    "mutate",
    [
        lambda f: f.before.append(f.before.pop(0)),  # ordering moved
        lambda f: f.policies[C].update(enabled=False),  # a policy was edited
        lambda f: (
            f.before.append(OTHER),
            f.policies[OTHER].update(source={"zoneId": VPN}),
        ),  # added
    ],
)
async def test_concurrent_change_aborts(settings, fake, mutate):
    # First snapshot is 1 ordering GET + 4 policy GETs; change things before the re-check.
    def hook(f, n):
        if n == 6:
            mutate(f)

    fake.on_get = hook
    with pytest.raises(ConcurrentChangeError):
        await run(settings, [A, B, D, C], confirm=True)
    assert fake.puts == []


async def test_api_error_reports_state_without_retry(settings, fake):
    fake.put_error = APIError("boom", status_code=500)
    with pytest.raises(APIError) as exc:
        await run(settings, [A, B, D, C], confirm=True)
    msg = str(exc.value)
    assert "Reorder PUT failed" in msg and "boom" in msg
    assert f"'beforeSystemDefined': ['{A}', '{B}', '{C}', '{D}']" in msg  # state read back
    assert len(fake.puts) == 1


async def test_readback_flags_non_index_changes(settings, fake):
    real_put = fake.put

    async def put_and_flip(endpoint, json_data, params=None, retry=True):
        out = await real_put(endpoint, json_data, params, retry)
        fake.policies[D]["action"] = {"type": "BLOCK"}
        return out

    fake.put = put_and_flip
    with pytest.raises(APIError, match="changed fields other than index: \\['action'\\]"):
        await run(settings, [A, B, D, C], confirm=True)


async def test_rejects_policy_outside_pair_listed_by_controller(settings, fake):
    fake.before = [A, B, C, D, OTHER]
    with pytest.raises(APIError, match="in this zone pair but it is"):
        await run(settings, [A, B, C, D, OTHER], dry_run=True)


async def test_readback_flags_ordering_mismatch(settings, fake):
    real_put = fake.put

    async def put_wrong(endpoint, json_data, params=None, retry=True):
        await real_put(endpoint, json_data, params, retry)
        fake.before = [A, B, C, D]  # controller ignored the new order
        return json_data

    fake.put = put_wrong
    with pytest.raises(APIError, match="ordering read back as"):
        await run(settings, [A, B, D, C], confirm=True)


async def test_real_client_sends_put_once_on_timeout(settings, monkeypatch):
    """Drive the real UniFiClient over a mock transport: a timed-out PUT is not retried."""
    import httpx

    from src.api.client import UniFiClient

    fake = FakeController()
    methods: list[str] = []

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr("src.api.client.asyncio.sleep", no_sleep)

    async def handler(request: httpx.Request) -> httpx.Response:
        methods.append(request.method)
        if request.method == "PUT":
            raise httpx.ReadTimeout("timed out", request=request)
        params = dict(request.url.params) or None
        return httpx.Response(200, json=await fake.get(request.url.path, params))

    def make_client(s: Settings) -> UniFiClient:
        c = UniFiClient(s)
        c.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        c._authenticated = True
        return c

    with (
        patch("src.tools.firewall_policies.UniFiClient", side_effect=make_client),
        patch("src.tools.firewall_policies.log_audit"),
    ):
        with pytest.raises(APIError, match="Reorder PUT failed") as exc:
            await reorder_firewall_policies(
                VPN, VPN, [A, B, D, C], site_id=SITE, settings=settings, confirm=True
            )
    assert methods.count("PUT") == 1
    assert settings.max_retries > 0  # the default would otherwise have retried
    assert f"'beforeSystemDefined': ['{A}', '{B}', '{C}', '{D}']" in str(exc.value)
