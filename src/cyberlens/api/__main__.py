import argparse
import uvicorn

ap = argparse.ArgumentParser(description="Serve the CyberLens API and web UI")
ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", type=int, default=8000)
a = ap.parse_args()
uvicorn.run("cyberlens.api.app:app", host=a.host, port=a.port)
