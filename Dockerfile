# Heimnetz Security Agent - Docker Image
# Optimiert für Synology NAS

FROM python:3.12-slim-bookworm

# Metadata
LABEL maintainer="Heimnetz Security"
LABEL description="Network Security Agent for Home Networks"
LABEL version="1.0.0"

# Environment
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV TZ=Europe/Berlin

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Network scanning tools
    arp-scan \
    nmap \
    net-tools \
    iproute2 \
    iputils-ping \
    tcpdump \
    # Build dependencies
    gcc \
    libffi-dev \
    # Cleanup
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

# Create app user (non-root for security)
RUN groupadd -r heimnetz && useradd -r -g heimnetz heimnetz

# Create directories
RUN mkdir -p /app /data/logs && chown -R heimnetz:heimnetz /app /data

WORKDIR /app

# Copy requirements first (for Docker layer caching)
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY --chown=heimnetz:heimnetz . .

# Create volume mount points
VOLUME ["/data", "/app/config"]

# Expose dashboard port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8080/api/status || exit 1

# Note: Running as root is required for network scanning
# In a production environment, use capabilities instead:
# RUN setcap cap_net_raw,cap_net_admin+eip /usr/bin/python3
USER root

# Start the agent
ENTRYPOINT ["python", "main.py"]
CMD ["-c", "/app/config/config.yaml"]
