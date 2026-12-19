FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MADAR_DATA_DIR=/app/data \
    PORT=8000

WORKDIR /app
# ffmpeg renders the video; fontconfig + libraqm give Pillow Arabic
# shaping/fallback. The Arabic font itself is embedded in server.py
# (verified by a glyph probe before delivery) because the system font
# path alone produced tofu boxes in production.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ffmpeg fonts-noto-core fonts-dejavu-core fontconfig libraqm0 \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py .
RUN useradd --create-home --uid 10001 madar && mkdir -p /app/data && chown -R madar:madar /app
USER madar

VOLUME ["/app/data"]
EXPOSE 8000
CMD ["sh", "-c", "uvicorn server:app --host 0.0.0.0 --port ${PORT} --workers 1 --proxy-headers"]
