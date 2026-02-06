FROM python:3.11-slim-bookworm

# Install system dependencies for security tools
RUN apt-get update && apt-get install -y \
    docker.io \
    curl \
    wget \
    git \
    build-essential \
    libssl-dev \
    libffi-dev \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

ENV PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY advanced_security_server.py .

# Comment out user restriction for full capabilities
# RUN useradd -m -u 1000 mcpuser && \
#     chown -R mcpuser:mcpuser /app
# USER mcpuser

# Run as root for full tool access
CMD ["python", "advanced_security_server.py"]