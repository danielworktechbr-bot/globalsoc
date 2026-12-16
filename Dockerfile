FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV GLOBALSOC_DB=/data/globalsoc.db PORT=8000 PYTHONPATH=/app/backend
RUN mkdir -p /data && useradd -m soc && chown -R soc /app /data
USER soc
EXPOSE 8000
CMD ["python", "-m", "globalsoc.app"]
