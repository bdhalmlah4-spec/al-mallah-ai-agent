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
        ffmpeg espeak-ng fonts-noto-core fonts-dejavu-core fontconfig libraqm0 \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# Real server-side Chromium for the live browser session.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN playwright install --with-deps chromium && chmod -R a+rX /ms-playwright \
    && rm -rf /var/lib/apt/lists/*

COPY server.py madar_browser.py madar_gen.py madar_selftest.py madar_tiktok.py madar_connect.py ./
RUN useradd --create-home --uid 10001 madar && mkdir -p /app/data && chown -R madar:madar /app
USER madar

EXPOSE 8000
CMD ["sh", "-c", "uvicorn server:app --host 0.0.0.0 --port ${PORT} --workers 1 --proxy-headers"]
