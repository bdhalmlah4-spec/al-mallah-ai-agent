FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && playwright install --with-deps chromium
COPY server.py .
RUN mkdir -p data sandbox
VOLUME ["/app/data", "/app/sandbox"]
EXPOSE 8765
CMD ["python3", "server.py"]
