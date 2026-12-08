# Shopfront Orders API (Lab F): FastAPI on uvicorn, one worker (its data is in
# memory and seeded at start).
FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
RUN useradd --system --no-create-home orders
USER orders
EXPOSE 5060
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "5060", "--workers", "1", "--no-server-header"]
