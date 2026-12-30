"""The deprecation notice reaches MCP clients without altering the tools' own output.

These go through a real MCP client session, because the notice is added by the server and not by
the tool functions. Hermetic: fetch() is mocked.
"""

import asyncio
import unittest
from unittest import mock

from mcp.shared.memory import create_connected_server_and_client_session

import ionix


def with_session(action):
    async def go():
        async with create_connected_server_and_client_session(ionix.mcp._mcp_server) as session:
            return await action(session)

    return asyncio.run(go())


def call(name, arguments, data):
    with mock.patch.object(ionix, "fetch", return_value=data):
        return with_session(lambda s: s.call_tool(name, arguments))


class DeprecationNoticeTest(unittest.TestCase):
    def assert_data_then_notice(self, result, expected):
        self.assertEqual([block.text for block in result.content], [expected, ionix.DEPRECATION_NOTICE])
        self.assertFalse(result.isError)
        # Clients may prefer structured output over the content blocks, which would hide the notice.
        self.assertIsNone(result.structuredContent)

    def test_notice_follows_unmodified_data(self):
        data = {"count": 1, "results": [{"asset": "a.example.com"}]}
        self.assert_data_then_notice(call("get_discovery_org_assets", {}, data), str(data))

    def test_notice_follows_api_errors(self):
        data = {"error": "IONIX API returned HTTP 401 Unauthorized", "status_code": 401}
        self.assert_data_then_notice(call("get_action_items_open", {}, data), str(data))

    def test_invalid_arguments_are_still_reported_as_errors(self):
        result = call("get_threat_center_posts", {"limit": "many"}, {})
        self.assertTrue(result.isError)
        self.assertIn("valid integer", result.content[0].text)

    def test_no_tool_advertises_structured_output(self):
        tools = with_session(lambda s: s.list_tools()).tools
        self.assertTrue(tools)
        self.assertEqual([t.name for t in tools if t.outputSchema is not None], [])

    def test_server_instructions_carry_the_notice(self):
        self.assertEqual(ionix.mcp.instructions, ionix.DEPRECATION_NOTICE)


if __name__ == "__main__":
    unittest.main()
