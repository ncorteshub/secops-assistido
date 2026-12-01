FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt pyproject.toml ./
COPY secops_core/ ./secops_core/
COPY api/ ./api/
COPY dashboard/ ./dashboard/

RUN pip install --no-cache-dir -e .

EXPOSE 8000

CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]

