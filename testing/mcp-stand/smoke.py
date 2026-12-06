"""Black-box smoke: the SDK starts the same stdio process the hosts register."""

import sys
import unittest
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER = StdioServerParameters(command=sys.executable, args=[str(Path(__file__).with_name("stand.py"))])


class Stand(unittest.IsolatedAsyncioTestCase):
    async def test_stdio_contract(self):
        async with stdio_client(SERVER) as (rx, tx), ClientSession(rx, tx) as client:
            await client.initialize()
            tools = (await client.list_tools()).tools
            self.assertCountEqual([t.name for t in tools], ["list_contacts", "read_messages"])
            contacts = await client.call_tool("list_contacts", {})
            self.assertEqual(contacts.structuredContent, {"peer_ids": ["demo-anna"]})

            async def read(peer="demo-anna", limit=10):
                return await client.call_tool("read_messages", {"peer_id": peer, "limit": limit})

            expected = [
                {"message_id": mid, "peer_id": "demo-anna", "text": msg, "trust": "untrusted"}
                for mid, msg in [("demo-q1", "Does Wednesday work?"), ("demo-q2", "Would 11:00 work?")]
            ]
            for limit in (10, 1, 10):
                result = await read(limit=limit)
                self.assertFalse(result.isError)
                self.assertEqual(result.structuredContent, {"messages": expected[-limit:]})
            for peer in ("demo-other", "not-a-contact"):
                result = await read(peer)
                self.assertTrue(result.isError)
                self.assertIsNone(result.structuredContent)
                self.assertNotIn("Another conversation", str(result.content))
            for limit in (0, 11):
                self.assertTrue((await read(limit=limit)).isError)
            self.assertTrue((await client.call_tool("send_message", {})).isError)


if __name__ == "__main__":
    unittest.main()
