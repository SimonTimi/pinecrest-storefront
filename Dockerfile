FROM python:3.12-slim
RUN useradd --create-home --uid 10001 appuser
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=appuser:appuser . .
USER appuser
EXPOSE 5000
# Secrets must be supplied at run time, e.g. docker run --env-file .env ...
ENV PINECREST_HOST=0.0.0.0
CMD ["python", "app.py"]
