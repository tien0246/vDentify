FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    "fastmcp>=2.0.0" \
    "python-binexport==0.4.0" \
    "python-bindiff==0.3.1" \
    "starlette>=0.41.0" \
    "pydantic>=2.9.0"

COPY server.py /app/server.py

EXPOSE 8891

CMD ["python", "/app/server.py"]
