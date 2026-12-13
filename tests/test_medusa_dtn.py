import sys
import unittest
import tempfile

from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "engine")
)

from medusa_dtn import DTN


class TestMedusaDTN(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        self.path = Path(tmp.name) / "dtn.sqlite"
        self.dtn = DTN(self.path)
        self.addCleanup(lambda: self.dtn.close())

        self.mid = self.dtn.create(
            "A", "C", "SYNTHETIC-EVIDENCE", 0, 100
        )

    def test_disruption_recovery(self):
        self.assertEqual(
            self.dtn.contact("A", "B", 1, False), 0
        )
        self.assertEqual(self.dtn.delivered("C", 1), [])

        self.dtn.contact("A", "B", 10)
        self.dtn.contact("B", "C", 20)

        self.assertEqual(
            self.dtn.delivered("C", 20)[0]["id"],
            self.mid
        )

    def test_persistence_after_restart(self):
        self.dtn.contact("A", "B", 1)
        self.dtn.close()
        self.dtn = DTN(self.path)

        self.dtn.contact("B", "C", 2)
        self.assertEqual(
            len(self.dtn.delivered("C", 2)), 1
        )

    def test_duplicate_rejected(self):
        self.assertEqual(self.dtn.contact("A", "B", 1), 1)
        self.assertEqual(self.dtn.contact("A", "B", 2), 0)

    def test_expired_message(self):
        self.assertEqual(
            self.dtn.contact("A", "C", 100), 0
        )
        self.assertEqual(self.dtn.delivered("C", 100), [])

        event = self.dtn.db.execute(
            "SELECT status FROM events WHERE id=?",
            (self.mid,)
        ).fetchone()

        self.assertEqual(event[0], "EXPIRED")

    def test_corrupted_message(self):
        with self.dtn.db:
            self.dtn.db.execute(
                "UPDATE messages SET body=? WHERE id=?",
                ("MODIFIED", self.mid)
            )

        self.assertEqual(self.dtn.contact("A", "C", 1), 0)

        event = self.dtn.db.execute(
            "SELECT status FROM events WHERE id=?",
            (self.mid,)
        ).fetchone()

        self.assertEqual(event[0], "HASH_MISMATCH")

    def test_intermediate_node_not_destination(self):
        self.dtn.contact("A", "B", 1)
        self.assertEqual(self.dtn.delivered("B", 1), [])

        self.dtn.contact("B", "C", 2)
        self.assertEqual(
            len(self.dtn.delivered("C", 2)), 1
        )


if __name__ == "__main__":
    unittest.main()
