FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    fastmcp>=2.0.0 \
    httpx>=0.28.0 \
    starlette>=0.41.0 \
    pydantic>=2.9.0

COPY server.py /app/server.py

EXPOSE 8893

CMD ["python", "/app/server.py"]
