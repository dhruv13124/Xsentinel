# XSentinel

Two-stage network intrusion detection (benign vs malicious, then attack type) with a FastAPI backend and React dashboard. Training follows a sealed test protocol: only `evaluate.py` scores `test.parquet`.

Current artifact status: artifacts were regenerated from the CICIDS2017 CSV archive linked into `ml/data/raw/`. This archive is the machine-learning CSV form and does not include original Flow ID, source IP, source port, destination IP, or timestamp columns. The pipeline was run with `--allow-missing-metadata`, so `flow_uid` values are synthesized from source file and row position, and dashboard IP/timestamp fields are unavailable for this run.

## Layout

See repository tree: `ml/` (offline pipeline), `backend/` (API + SQLite), `frontend/` (Vite React UI).

## Quick start (demo data)

```bash
cd ml
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python preprocess.py --demo
python features.py
python train.py
python select_model.py
python evaluate.py   # run once for final test report
python explain.py

cd ../backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python main.py

cd ../frontend
npm install
npm run dev
```

Open http://localhost:5173 — API proxied to http://127.0.0.1:8000.

## Real CICIDS2017

Place TrafficLabelling CSV files in `ml/data/raw/`, then run `python preprocess.py` (no `--demo`).

If using the common CICIDS2017 machine-learning CSV archive without Flow ID/IP/timestamp metadata, run:

```bash
python preprocess.py --allow-missing-metadata
```

That mode is valid for model metrics, but it cannot support paper claims about real source-IP display or source-IP blocking because the archive does not contain those metadata fields.

## API

| Route | Purpose |
|-------|---------|
| `POST /predict` | Stage 1 → Stage 2 inference |
| `POST /explain` | SHAP + LIME explanation for submitted features |
| `GET /explain/{flow_uid}` | SHAP + LIME explanation for one replayed held-out flow |
| `GET /incidents` | SQLite incidents |
| `GET /firewall` | Simulated blocks |
| `POST /simulate` | Replay held-out test flows by class |
| `GET /metrics` | Validation + sealed test metrics |
| `WS /ws/stream` | Live replay of evaluated test flows |

## Risk

`R = 100 × (0.6·S + 0.4·C)` with severity weights in `backend/config.py`. Benign flows receive no risk score and no response. Levels are `<40 Low`, `40-64 Medium`, `65-84 High`, and `>=85 Critical`; only Critical performs a simulated IP block.

## Results

Real CICIDS2017 ML CSV run, selected on validation:

- Selected model: Stage 1 XGBoost, Stage 2 Random Forest
- Validation macro-F1: `0.8965`
- Sealed test accuracy: `0.9983`
- Sealed test macro-F1: `0.8769`
- Train/val/test flow counts after deduplication: `1,630,792 / 268,076 / 335,095`
- Duplicates removed: `596,780`

Rare-class support remains tiny: Heartbleed has `2` test flows and Infiltration has `5`, so those per-class scores should be reported with their supports.

Training resource measurements from this machine:

| Model fit | Rows | Features | Time (s) | Peak memory (MB) | Avg CPU (%) | Peak CPU (%) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Stage 1 Random Forest | 2,770,288 | 40 | 199.211 | 1,418.89 | 63.74 | 100.00 |
| Stage 1 XGBoost | 2,770,288 | 40 | 14.776 | 1,048.31 | 60.43 | 100.00 |
| Stage 2 Random Forest | 1,131,488 | 40 | 42.260 | 1,283.70 | 60.27 | 100.00 |
| Stage 2 XGBoost | 1,131,488 | 40 | 32.462 | 904.69 | 49.01 | 89.40 |

These resource numbers are measured during the four final `.fit()` calls in `train.py`; they do not include preprocessing, feature selection, validation scoring, test evaluation, or SHAP generation.

## Project status

- [x] ML skeleton: preprocess, feature selection, train, select, evaluate, explain
- [x] Backend skeleton: inference, risk, response, explainer, stream, database
- [x] Backend routes and WebSocket
- [x] Frontend dashboard and pages
- [x] Backend risk/response/schema rules aligned with the spec
- [x] Strict label mapping and preprocessing contract checks
- [x] Real CICIDS2017 ML CSV run completed
- [ ] Results copied from real `ml/artifacts/metrics.json` into the paper
