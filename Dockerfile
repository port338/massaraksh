FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY maskgate ./maskgate
RUN pip install --no-cache-dir . && useradd -m maskgate

USER maskgate
EXPOSE 8090
ENV MASKGATE_UPSTREAM=https://api.openai.com/v1
ENTRYPOINT ["uvicorn", "maskgate.proxy:app", "--host", "0.0.0.0", "--port", "8090"]
