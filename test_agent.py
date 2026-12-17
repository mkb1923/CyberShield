import agent, tempfile, os, unittest
from unittest.mock import patch, MagicMock


class Test(unittest.TestCase):
    def test_restart(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.dict(os.environ, TOKEN="test"),
            patch("agent.urllib.request.build_opener") as op,
        ):
            p = d + "/log"
            with open(p, "wb") as f:
                f.write(os.urandom(8).hex().encode() + b"\n")
            db = agent.connect(p + ".db")
            op.return_value.open.side_effect = OSError
            self.assertRaises(OSError, agent.poll, db, p, "linux", "https://localhost")
            db.close()
            db = agent.connect(p + ".db")
            op.return_value.open.side_effect = None
            res = MagicMock(status=202)
            res.read.return_value = b'{"id":"ack"}'
            op.return_value.open.return_value.__enter__.return_value = res
            agent.poll(db, p, "linux", "https://localhost")
            self.assertEqual(op.return_value.open.call_count, 2)
            self.assertFalse(db.execute("select * from spool").fetchall())
            db.close()


class Delivery(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = directory.name + "/log"
        env = patch.dict(os.environ, TOKEN="test")
        env.start()
        self.addCleanup(env.stop)
        opener = patch("agent.urllib.request.build_opener")
        self.send = opener.start().return_value.open
        self.addCleanup(opener.stop)

    def poll(self):
        db = agent.connect(self.path + ".db")
        try:
            agent.poll(db, self.path, "linux", "https://localhost")
        finally:
            db.close()

    def rows(self):
        db = agent.connect(self.path + ".db")
        try:
            return (
                db.execute("select body from spool order by id").fetchall(),
                db.execute("select body,reason from rejected order by id").fetchall(),
            )
        finally:
            db.close()

    @staticmethod
    def ack():
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 202
        response.read.return_value = b'{"id":"ok"}'
        return response

    @staticmethod
    def error(code, reason=None):
        headers = {"X-Ingest-Rejection": reason} if reason else {}
        return agent.urllib.error.HTTPError(
            "https://localhost", code, "", headers, None
        )

    def test_rejected_between_valid_records(self):
        bad = [
            (b"\n", 422, "empty_line"),
            (b"\xff\n", 422, "invalid_utf8"),
            (b"x" * 65537 + b"\n", 413, "line_too_long"),
            (b"a\0b\n", 422, "null_byte"),
            (b"x" * 1048576 + b"\n", 413, "body_too_large"),
        ]
        with open(self.path, "wb") as f:
            f.write(b"first\n")
            f.writelines(body for body, _, _ in bad)
            f.write(b"last\n")
        self.send.side_effect = [
            self.ack(),
            *[self.error(code, reason) for _, code, reason in bad[:-1]],
            self.error(413),
            self.ack(),
        ]
        with self.assertLogs(level="WARNING") as logs:
            self.poll()
        self.assertEqual(self.send.call_args.args[0].data, b"last\n")
        self.assertEqual(self.rows(), ([], [(b, r) for b, _, r in bad]))
        for _, _, reason in bad:
            self.assertIn(reason, " ".join(logs.output))
        self.poll()
        self.assertEqual(self.send.call_count, len(bad) + 2)

    def test_retry_after_restart(self):
        for status in [None, 401, 403, 429, 500, 503, 422, 413]:
            with self.subTest(status=status):
                with open(self.path, "ab") as f:
                    f.write(b"one\ntwo\n")
                self.send.reset_mock()
                error = (
                    self.error(status)
                    if status
                    else agent.urllib.error.URLError("offline")
                )
                self.send.side_effect = [error, self.ack(), self.ack()]
                with self.assertRaises(OSError):
                    self.poll()
                self.assertEqual(self.rows(), ([(b"one\n",), (b"two\n",)], []))
                with patch.dict(os.environ, TOKEN="renewed"):
                    self.poll()
                sent = [call.args[0].data for call in self.send.call_args_list]
                self.assertEqual(sent, [b"one\n", b"one\n", b"two\n"])
                self.assertEqual(self.rows(), ([], []))

    def test_failed_move_rolls_back(self):
        with open(self.path, "wb") as f:
            f.write(b"\nnext\n")
        db = agent.connect(self.path + ".db")
        db.execute(
            "create trigger fail before delete on spool "
            "begin select raise(abort, 'failed'); end"
        )
        db.close()
        self.send.side_effect = self.error(422, "empty_line")
        with self.assertRaises(agent.sqlite3.IntegrityError):
            self.poll()
        self.assertEqual(self.rows(), ([(b"\n",), (b"next\n",)], []))
