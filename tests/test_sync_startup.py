import asyncio
import unittest
from unittest.mock import AsyncMock, call, patch

from app import sync


class StartupSyncTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.node = dict(id=9, api_key="key", cert_pem="cert", status="offline")
        for override in (patch.object(sync, "_NODE_LOCKS", {}), patch.object(sync, "_LOCK_STATUS", {}),
                         patch.object(sync, "mark"), patch.object(sync, "active_users", return_value=["fresh"]),
                         patch.object(sync, "desired_state", return_value={"api_lock": True}),
                         patch.object(sync.openvpn, "node_busy", return_value=False)):
            override.start()
            self.addCleanup(override.stop)

    async def test_only_failed_node_retries_without_blocking_sync(self):
        tasks = []
        gate = asyncio.Event()
        healthy = dict(self.node, id=10)
        attempts = []

        async def delay(seconds):
            await gate.wait()

        async def send(node, method, path, state, timeout):
            self.assertNotIn("force", state)
            attempts.append(node["id"])
            if attempts == [9]:
                raise sync.nodes.NodeError("connection refused")
            return {"api_lock_verified": True}

        with patch.object(sync, "q", side_effect=lambda sql: [self.node, healthy] if "nodes" in sql else []), \
                patch.object(sync, "q1", side_effect=lambda sql, ids: self.node if ids == (9,) else healthy), \
                patch.object(sync, "poll_stats", side_effect=lambda n: (n, None)), \
                patch.object(sync.monitor, "observe", new_callable=AsyncMock), patch.object(sync, "bot", bot=None), \
                patch.object(sync.nodes, "call", side_effect=send), \
                patch.object(asyncio, "sleep", side_effect=delay) as sleep:
            await asyncio.wait_for(sync.sync_all(tasks), timeout=2)
            self.assertEqual(attempts, [9, 10])
            self.assertEqual(len(tasks), 1)
            gate.set()
            await asyncio.gather(*tasks)
            sleep.assert_awaited_once_with(2)
            self.assertEqual(attempts, [9, 10, 9])
            sync.desired_state.assert_called_with(self.node, ["fresh"])

    async def test_unreachable_node_has_bounded_retries(self):
        with patch.object(sync, "q1", return_value=self.node), patch.object(asyncio, "sleep") as sleep, \
                patch.object(sync.nodes, "call", side_effect=sync.nodes.NodeError("offline")) as send:
            await sync.retry_startup(self.node)
            self.assertEqual(sleep.await_args_list, [call(2), call(5), call(10)])
            self.assertEqual(send.await_count, 3)

    async def test_retry_skips_recovered_removed_or_replaced_node(self):
        with patch.object(asyncio, "sleep"), patch.object(sync.nodes, "call") as send:
            for fresh in (None, dict(self.node, status="online"), dict(self.node, api_key="changed"),
                          dict(self.node, cert_pem="changed")):
                with patch.object(sync, "q1", return_value=fresh):
                    await sync.retry_startup(self.node)
            send.assert_not_awaited()
            self.assertFalse(sync._LOCK_STATUS)

    async def test_only_first_cycle_schedules_retries_and_shutdown_cancels_them(self):
        event = asyncio.Event()
        pending = []

        async def cycle(tasks):
            if not pending:
                pending.append(asyncio.create_task(asyncio.Event().wait()))
                tasks.extend(pending)
                event.set()
            else:
                self.assertIsNone(tasks)
                raise asyncio.CancelledError

        with patch.object(sync, "sync_event", return_value=event), patch.object(asyncio, "sleep"), \
                patch.object(sync, "sync_all", side_effect=cycle):
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(sync.sync_loop(), timeout=2)
            self.assertTrue(pending[0].cancelled())
