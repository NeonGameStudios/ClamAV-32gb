import unittest
from largefile_ram_virtual_lifetime import validate


def event(name, stamp, owner=1, view="0xab", output=100):
    return (f"cli_scanscript: RAM_VIRTUAL_EVENT event={name} monotonic_ns={stamp} "
            f"view={view} source_map=0xcd owner_object_id={owner} owner_recursion_level=1 "
            f"source_bytes=200 output_bytes={output} index_bytes=40")


class LifetimeTests(unittest.TestCase):
    def good(self, start=1):
        return [event(name, index + start) for index, name in
                enumerate(("created", "indexed", "scan-begin", "scan-end", "released"))]

    def test_complete_and_reused_address(self):
        lines = self.good()
        result = validate("\n".join(lines), 200)
        self.assertEqual(result[0]["lifetime_ns"], 4)
        self.assertEqual(len(validate("\n".join(lines + self.good(start=6)), 200)), 2)
        with self.assertRaises(ValueError):
            validate("\n".join(lines + self.good()), 200)

    def test_missing_release_retention_and_owner_mismatch_reject(self):
        for lines in (self.good()[:-1], self.good()[:-1] + [event("retained", 5)],
                      self.good()[:2] + [event("scan-begin", 3, owner=2)]):
            with self.assertRaises(ValueError):
                validate("\n".join(lines))

    def test_reversed_time_changed_view_and_wrong_size_reject(self):
        lines = self.good()
        for changed in (lines[:2] + [event("scan-begin", 1)] + lines[3:],
                        lines[:2] + [event("scan-begin", 3, output=101)] + lines[3:]):
            with self.assertRaises(ValueError):
                validate("\n".join(changed))
        with self.assertRaises(ValueError):
            validate("\n".join(lines), 201)


if __name__ == "__main__":
    unittest.main()
