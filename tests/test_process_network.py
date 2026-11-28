import asyncio
import sys
import unittest

from network_bridge.model import OperationError
from network_bridge.network import addresses, parse_route, route_to
from network_bridge.process import OUTPUT_LIMIT, run, spawn, terminate


class NativeTests(unittest.IsolatedAsyncioTestCase):
    async def test_output_and_stop(self):
        loop = asyncio.get_running_loop()
        result = await run((sys.executable, "-c", "print('x'*100000)"), loop.time() + 3)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(result.stdout), OUTPUT_LIMIT)
        self.assertTrue(result.truncated)
        child = await spawn((sys.executable, "-c", "import time;time.sleep(60)"))
        result = await terminate(child, loop.time() + 5)
        self.assertEqual(result.state, "Stopped")
        self.assertIsNotNone(child.process.returncode)
        self.assertEqual((await terminate(child, loop.time() + 3)).state, "Stopped")

    async def test_timeout(self):
        result = await run(
            (sys.executable, "-c", "import time;time.sleep(60)"),
            asyncio.get_running_loop().time() + 0.1,
        )
        self.assertTrue(result.timeout)

    async def test_readonly_facts(self):
        self.assertTrue(any(a.address == "127.0.0.1" for a in await addresses()))
        self.assertEqual((await route_to("127.0.0.1")).interface, "lo")
        with self.assertRaises(OperationError):
            parse_route(b"[]", "127.0.0.1")

    async def test_input_eof(self):
        result = await run(
            (sys.executable, "-c", "import sys; print(sys.stdin.read())"),
            asyncio.get_running_loop().time() + 3,
            input_data=b"owned pipe",
        )
        self.assertEqual(result.stdout.strip(), b"owned pipe")
        self.assertFalse(result.truncated)
