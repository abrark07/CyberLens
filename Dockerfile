# Stage 1 — build the web UI (only this stage needs npm; the result is static files)
FROM node:22-slim AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 2 — offline runtime: Python analytics + API serving the built UI
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY config ./config
COPY src ./src
COPY tests ./tests
COPY scripts ./scripts
RUN mkdir -p docs
COPY pytest.ini ./
COPY --from=ui /ui/dist ./frontend/dist
ENV PYTHONPATH=/app/src PYTHONWARNINGS=ignore
EXPOSE 8000
# data/ (submissions, warehouse, ground truth) is mounted as a volume
CMD ["sh", "-c", "[ -f data/warehouse/review_queues.parquet ] || python -m cyberlens.run; exec python -m cyberlens.api --host 0.0.0.0 --port 8000"]
