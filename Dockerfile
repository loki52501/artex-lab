FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir flask==3.0.3 gunicorn==22.0.0
COPY app.py .
ENV PORT=8080 DB_PATH=/tmp/lab.db
EXPOSE 8080
# One worker: the lab keeps its state in one SQLite file and resets it on every start.
CMD ["gunicorn", "-w", "1", "-b", "0.0.0.0:8080", "--access-logfile", "-", "app:app"]
