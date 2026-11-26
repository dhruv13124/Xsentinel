"""
Replays held-out test flows after evaluation.
Uses test_meta + feature rows from test.parquet — no training or tuning.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, AsyncIterator

import pandas as pd

from config import ML_PROC


class TestFlowReplayer:
    def __init__(self) -> None:
        self._test: pd.DataFrame | None = None
        self._meta: pd.DataFrame | None = None
        self._preds: pd.DataFrame | None = None
        self._features: list[str] = []
        self._load()

    def _load(self) -> None:
        test_path = ML_PROC / "test.parquet"
        meta_path = ML_PROC / "test_meta.parquet"
        if not test_path.exists() or not meta_path.exists():
            return
        self._test = pd.read_parquet(test_path)
        self._meta = pd.read_parquet(meta_path)
        pred_path = ML_PROC / "test_predictions.parquet"
        if pred_path.exists():
            self._preds = pd.read_parquet(pred_path)
        art = Path(__file__).resolve().parents[2] / "ml" / "artifacts" / "feature_list.json"
        if art.exists():
            self._features = json.loads(art.read_text())

    def available(self) -> bool:
        return self._test is not None and self._meta is not None

    def classes(self) -> list[str]:
        if self._test is None:
            return []
        return sorted(self._test["class"].unique().tolist())

    def iter_flows(
        self, attack_class: str | None = None, limit: int | None = None
    ) -> list[dict[str, Any]]:
        if not self.available():
            return []
        df = self._test.merge(self._meta, on="flow_uid", how="left")
        if self._preds is not None:
            preds=self._preds[["flow_uid","predicted_class"]].rename(columns={"predicted_class":"predicted_label"})
            df = df.merge(
                preds,
                on="flow_uid",
                how="left",
            )
        if attack_class:
            df = df[df["class"] == attack_class]
        if limit:
            df = df.head(limit)

        out = []
        for _, row in df.iterrows():
            features = {f: float(row[f]) for f in self._features if f in row.index}
            meta = {
                "flow_uid": row["flow_uid"],
                "flow_id_orig": row.get("Flow ID"),
                "src_ip": row.get("Source IP"),
                "dst_ip": row.get("Destination IP"),
                "src_port": int(row.get("Source Port", 0) or 0),
                "dst_port": int(row.get("Destination Port", 0) or 0),
                "protocol": int(row.get("Protocol", 6) or 6),
                "timestamp": str(row.get("Timestamp", "")),
            }
            out.append(
                {
                    "flow_uid": row["flow_uid"],
                    "true_label": row["class"],
                    "predicted_label": row.get("predicted_label"),
                    "features": features,
                    "meta": meta,
                }
            )
        return out

    def get_flow(self, flow_uid: str | int) -> dict[str, Any] | None:
        target_uid = str(flow_uid)
        for item in self.iter_flows(limit=None):
            if str(item["flow_uid"]) == target_uid:
                return item
        return None

    async def async_replay(
        self, attack_class: str | None, interval_sec: float, limit: int
    ) -> AsyncIterator[dict[str, Any]]:
        import asyncio

        for item in self.iter_flows(attack_class=attack_class, limit=limit):
            yield item
            await asyncio.sleep(interval_sec)
