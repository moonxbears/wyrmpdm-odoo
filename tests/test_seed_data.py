"""Offline validation for addons/hackpdm/data/hp_settings_data.xml (relocated AddonSeedDataFileTests)."""

from __future__ import annotations

import json
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET


REPO_ROOT = Path(__file__).resolve().parents[1]
SEED_DATA_XML = REPO_ROOT / "addons" / "hackpdm" / "data" / "hp_settings_data.xml"


def _field_map(record: ET.Element) -> dict[str, ET.Element]:
    return {el.attrib["name"]: el for el in record.findall("field") if "name" in el.attrib}


class AddonSeedDataFileTests(unittest.TestCase):
    """Verifies offline that the hackpdm addon's seed XML declares valid production hp.settings records."""

    def test_datafile_declares_only_unique_hp_settings_records(self) -> None:
        self.assertTrue(SEED_DATA_XML.is_file(), f"Missing seed data XML: {SEED_DATA_XML}")
        tree = ET.parse(SEED_DATA_XML)
        root = tree.getroot()
        data_nodes = root.findall("data")
        self.assertTrue(data_nodes, "Expected <data> wrapper inside <odoo>")
        self.assertTrue(all(d.attrib.get("noupdate") == "1" for d in data_nodes))

        records = root.findall(".//record")
        self.assertTrue(records, "Expected at least one <record> in hp_settings_data.xml")

        ids = [rec.attrib.get("id") for rec in records]
        self.assertTrue(all(ids), "Every <record> must declare a non-empty id attribute")
        self.assertEqual(len(ids), len(set(ids)), "Duplicate <record id=...> entries found")
        self.assertTrue(
            all(rec.attrib.get("model") == "hp.settings" for rec in records),
            "Seed data file must declare only hp.settings records",
        )

    def test_legacy_scalar_and_protocol_and_releases_records_present(self) -> None:
        root = ET.parse(SEED_DATA_XML).getroot()
        by_id = {rec.attrib["id"]: rec for rec in root.findall(".//record")}

        expected_scalars = {
            "hp_settings_restrict_properties": ("restrict_properties", "bool"),
            "hp_settings_restrict_types": ("restrict_types", "bool"),
            "hp_settings_enforce_sandbox_isolation": ("enforce_sandbox_isolation", "bool"),
            "hp_settings_client_version": ("client_version", "char"),
            "hp_settings_client_latest_version": ("client_latest_version", "char"),
            "hp_settings_client_download_url": ("client_download_url", "char"),
            "hp_settings_client_download_sha256": ("client_download_sha256", "char"),
            "hp_settings_protocol_version": ("protocol_version", "char"),
            "hp_settings_client_releases_json": ("client_releases_json", "char"),
        }
        for rec_id, (setting_name, setting_type) in expected_scalars.items():
            self.assertIn(rec_id, by_id, f"Missing seed record {rec_id}")
            fields = _field_map(by_id[rec_id])
            self.assertEqual(fields["name"].text, setting_name)
            self.assertEqual(fields["type"].text, setting_type)

        self.assertTrue((_field_map(by_id["hp_settings_client_version"])["char_value"].text or "").strip())
        self.assertEqual(_field_map(by_id["hp_settings_protocol_version"])["char_value"].text, "1")

        raw_manifest = _field_map(by_id["hp_settings_client_releases_json"])["char_value"].text
        self.assertIsNotNone(raw_manifest)
        manifest = json.loads(raw_manifest or "")
        self.assertEqual(manifest.get("schema"), 1)
        self.assertIsInstance(manifest.get("required_version"), str)
        editions = manifest.get("editions")
        self.assertIsInstance(editions, dict)
        for edition in ("lite", "full"):
            self.assertIn(edition, editions)
            ed_obj = editions[edition]
            self.assertIsInstance(ed_obj.get("latest_version"), str)
            self.assertIsInstance(ed_obj.get("release_notes_url"), str)
            self.assertIsInstance(ed_obj.get("packages"), dict)


if __name__ == "__main__":
    unittest.main()
