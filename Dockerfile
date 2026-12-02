FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY massaraksh ./massaraksh
RUN pip install --no-cache-dir . && useradd -m massaraksh

USER massaraksh
EXPOSE 8090
ENV MASSARAKSH_UPSTREAM=https://api.openai.com/v1
ENTRYPOINT ["uvicorn", "massaraksh.proxy:app", "--host", "0.0.0.0", "--port", "8090"]
