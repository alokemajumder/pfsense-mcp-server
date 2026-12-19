"""parent_id on the last nested-object update/delete tools (#119, #120, #121).

pkg-RESTAPI v2.11.1 requires `parent_id` on PATCH (body) and DELETE (query) for
child models. These tools sent only the child ID, so every call was rejected.
The JSON contract fixture covers POST/PATCH; DELETE bodies are asserted exactly.
"""

import inspect

import pytest

from pfsense_mcp_server.tools.traffic_shaper import (
    delete_shaper_queue,
    update_shaper_queue,
)
from pfsense_mcp_server.tools.vpn_advanced import (
    delete_ipsec_phase2_encryption,
    disconnect_openvpn_client,
    search_openvpn_server_connections,
    search_openvpn_server_routes,
    update_ipsec_phase2_encryption,
)
from pfsense_mcp_server.tools.vpn_ipsec import delete_ipsec_phase1_encryption
from tests.contract.schema import assert_payload_valid, capture_call


@pytest.mark.parametrize("tool", [
    update_shaper_queue, delete_shaper_queue,
    update_ipsec_phase2_encryption, delete_ipsec_phase2_encryption,
    delete_ipsec_phase1_encryption, disconnect_openvpn_client,
])
def test_parent_id_is_required(tool):
    param = inspect.signature(tool).parameters["parent_id"]
    assert param.default is inspect.Parameter.empty
    assert param.annotation is int


# ---------------------------------------------------------------------------
# Traffic-shaper queues (#119)
# ---------------------------------------------------------------------------

class TestShaperQueue:
    async def test_update_sends_parent_id(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {"id": 2}}
        result = await update_shaper_queue(queue_id=2, parent_id=0, priority=5, bandwidth=10)
        assert result["success"] is True
        assert set(result["fields_updated"]) == {"priority", "bandwidth"}
        method, endpoint, data = capture_call(mock_make_request)
        assert (method, endpoint) == ("PATCH", "/firewall/traffic_shaper/queue")
        assert data == {"id": 2, "parent_id": 0, "priority": 5, "bandwidth": 10}
        assert_payload_valid(mock_make_request)

    async def test_update_requires_a_field_to_change(self, mock_client, mock_make_request):
        result = await update_shaper_queue(queue_id=2, parent_id=0)
        assert result["success"] is False
        mock_make_request.assert_not_called()

    async def test_delete_sends_parent_id(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {}}
        result = await delete_shaper_queue(queue_id=2, parent_id=1, confirm=True)
        assert result["success"] is True
        method, endpoint, data = capture_call(mock_make_request)
        assert (method, endpoint) == ("DELETE", "/firewall/traffic_shaper/queue")
        assert data == {"id": 2, "parent_id": 1}

    async def test_delete_needs_confirm(self, mock_client, mock_make_request):
        result = await delete_shaper_queue(queue_id=2, parent_id=1)
        assert result["success"] is False
        mock_make_request.assert_not_called()


# ---------------------------------------------------------------------------
# IPsec encryption entries (#120)
# ---------------------------------------------------------------------------

class TestIpsecEncryption:
    async def test_phase2_update_sends_parent_id(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {}}
        result = await update_ipsec_phase2_encryption(
            encryption_id=3, parent_id=1, encryption_algorithm_name="aes", encryption_algorithm_keylen=128,
        )
        assert result["success"] is True
        assert set(result["fields_updated"]) == {"name", "keylen"}
        method, endpoint, data = capture_call(mock_make_request)
        assert (method, endpoint) == ("PATCH", "/vpn/ipsec/phase2/encryption")
        assert data == {"id": 3, "parent_id": 1, "name": "aes", "keylen": 128}
        assert_payload_valid(mock_make_request)

    async def test_phase2_update_requires_a_field_to_change(self, mock_client, mock_make_request):
        result = await update_ipsec_phase2_encryption(encryption_id=3, parent_id=1)
        assert result["success"] is False
        mock_make_request.assert_not_called()

    async def test_phase2_delete_sends_parent_id(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {}}
        result = await delete_ipsec_phase2_encryption(encryption_id=3, parent_id=1, confirm=True)
        assert result["success"] is True
        method, endpoint, data = capture_call(mock_make_request)
        assert (method, endpoint) == ("DELETE", "/vpn/ipsec/phase2/encryption")
        assert data == {"id": 3, "parent_id": 1}

    async def test_phase1_delete_sends_parent_id(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {}}
        result = await delete_ipsec_phase1_encryption(encryption_id=0, parent_id=2, confirm=True)
        assert result["success"] is True
        method, endpoint, data = capture_call(mock_make_request)
        assert (method, endpoint) == ("DELETE", "/vpn/ipsec/phase1/encryption")
        assert data == {"id": 0, "parent_id": 2}

    async def test_deletes_need_confirm(self, mock_client, mock_make_request):
        assert (await delete_ipsec_phase1_encryption(encryption_id=0, parent_id=2))["success"] is False
        assert (await delete_ipsec_phase2_encryption(encryption_id=3, parent_id=1))["success"] is False
        mock_make_request.assert_not_called()


# ---------------------------------------------------------------------------
# OpenVPN connections (#121)
# ---------------------------------------------------------------------------

class TestOpenVPNConnections:
    async def test_disconnect_sends_parent_id(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {}}
        result = await disconnect_openvpn_client(connection_id=4, parent_id=0, confirm=True)
        assert result["success"] is True
        assert result["parent_id"] == 0
        method, endpoint, data = capture_call(mock_make_request)
        assert (method, endpoint) == ("DELETE", "/status/openvpn/server/connection")
        assert data == {"id": 4, "parent_id": 0}

    async def test_disconnect_needs_confirm(self, mock_client, mock_make_request):
        result = await disconnect_openvpn_client(connection_id=4, parent_id=0)
        assert result["success"] is False
        mock_make_request.assert_not_called()

    @pytest.mark.parametrize("tool,endpoint", [
        (search_openvpn_server_connections, "/status/openvpn/server/connections"),
        (search_openvpn_server_routes, "/status/openvpn/server/routes"),
    ])
    async def test_server_filter_uses_parent_id(self, mock_client, mock_make_request, tool, endpoint):
        """Connection/route entries carry parent_id, not server_id: filtering on
        server_id matched nothing."""
        mock_make_request.return_value = {"data": []}
        result = await tool(server_id=1)
        assert result["success"] is True
        args, kwargs = mock_make_request.call_args
        assert (kwargs.get("method", args[0] if args else None)) == "GET"
        assert (kwargs.get("endpoint", args[1] if len(args) > 1 else None)) == endpoint
        sent = repr(kwargs) + repr(args)
        assert "parent_id" in sent
        assert "server_id" not in sent
