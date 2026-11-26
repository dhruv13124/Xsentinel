from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

import db
from routes import bind_engines, router
from services.explainer import ExplainerService
from services.inference import InferenceEngine
from services.stream import TestFlowReplayer
from services.live_stream import LiveStreamService


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    inf = InferenceEngine()
    exp = ExplainerService()
    rep = TestFlowReplayer()
    live=LiveStreamService(inference=inf,interface="en0",)
    bind_engines(inf, exp, rep,live)
    yield
    if live.running:
        live.stop()


app = FastAPI(title="XSentinel API", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
