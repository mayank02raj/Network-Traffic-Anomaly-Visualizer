FROM python:3.12-slim

LABEL maintainer="your.email@example.com"
LABEL description="Network Traffic Anomaly Visualizer"

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        tcpdump \
        libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml .
COPY net_anomaly/ net_anomaly/

RUN pip install --no-cache-dir -e .

RUN mkdir -p /app/output /app/samples

VOLUME ["/app/output", "/app/samples"]

ENTRYPOINT ["python", "-m", "net_anomaly"]
CMD ["--help"]
