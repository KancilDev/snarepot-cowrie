#!/usr/bin/env python3
"""OpenCTI connector: polls the local Medallion TAXII 2.1 collection and
ingests Cowrie STIX 2.1 bundles (Indicators, Sightings, Reports, Identities)
into OpenCTI for threat-intelligence monitoring."""

from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv
from pycti import OpenCTIConnectorHelper, get_config_variable
from taxii2client.v21 import Collection

CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.yml")

try:
    load_dotenv(Path(__file__).with_name(".env"))
except OSError:
    pass  # .env not readable by this user; rely on config.yml / environment


class TaxiiIngestConnector:
    def __init__(self) -> None:
        config: dict[str, Any] = {}
        if os.path.isfile(CONFIG_PATH):
            with open(CONFIG_PATH, "r") as fh:
                config = yaml.load(fh, Loader=yaml.FullLoader)

        self.helper = OpenCTIConnectorHelper(config)
        self.taxii_url = get_config_variable(
            "TAXII_COLLECTION_URL", ["connector", "taxii_collection_url"], config
        )
        self.taxii_user = get_config_variable(
            "TAXII_USER", ["connector", "taxii_user"], config
        )
        self.taxii_pass = get_config_variable(
            "TAXII_PASS", ["connector", "taxii_pass"], config
        )
        if not self.taxii_pass or "REPLACE_WITH" in str(self.taxii_pass):
            self.taxii_pass = os.environ.get("TAXII_PASS", "")
        self.interval = get_config_variable(
            "CONNECTOR_INTERVAL", ["connector", "interval_sec"], config, default=30
        )

    def start(self) -> None:
        self.helper.log_info("Starting TAXII polling loop")
        while True:
            try:
                self.poll_once()
            except Exception as exc:  # noqa: BLE001 - loop must survive
                self.helper.log_error(f"poll failed: {exc}")
            time.sleep(self.interval)

    def poll_once(self) -> None:
        collection = Collection(
            self.taxii_url, user=self.taxii_user, password=self.taxii_pass
        )
        raw_manifest = collection.get_manifest()
        manifest = raw_manifest.get("objects", raw_manifest)
        # fetch the full object envelope once; medallion rejects per-id
        # mime_type query filters, so filter locally instead.
        envelope = collection.get_objects()
        if isinstance(envelope, dict):
            all_objects = envelope.get("objects", [])
        else:
            all_objects = envelope
        new_ids = []
        processed = self.helper.get_state() or {}
        seen_ids: dict[str, str] = processed.get("seen_ids", {})
        for entry in manifest:
            obj_id = entry.get("id") if isinstance(entry, dict) else getattr(entry, "id", None)
            if obj_id is None or obj_id in seen_ids:
                continue
            new_ids.append(obj_id)

        if not new_ids:
            return

        # Import the whole bundle in one shot: the importer resolves
        # references between identity/indicator/report/sighting itself.
        bundle = {"type": "bundle", "id": f"bundle--{int(time.time())}", "objects": [
            obj for obj in all_objects if obj.get("id") in new_ids
        ]}
        if not bundle["objects"]:
            return
        try:
            self.helper.api.stix2.import_bundle(bundle, update=True)
            self.helper.log_info(f"ingested bundle with {len(bundle['objects'])} objects")
        except Exception as exc:  # noqa: BLE001
            self.helper.log_error(f"bundle import failed: {exc}")

        now = datetime.now(timezone.utc).isoformat()
        for obj_id in new_ids:
            seen_ids[obj_id] = now
        if len(seen_ids) > 5000:
            seen_ids = dict(sorted(seen_ids.items(), key=lambda kv: kv[1])[-2500:])
        self.helper.set_state({"seen_ids": seen_ids})

    def _ingest_stix_object(self, obj: dict) -> bool:
        """Deprecated per-object path, kept for fallback use."""
        return False


if __name__ == "__main__":
    connector = TaxiiIngestConnector()
    connector.start()
