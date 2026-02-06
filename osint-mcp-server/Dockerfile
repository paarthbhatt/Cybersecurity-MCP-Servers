# OSINT MCP Server - Enhanced capabilities
FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Set Python unbuffered mode
ENV PYTHONUNBUFFERED=1

# Install system dependencies for OSINT tools
RUN apt-get update && apt-get install -y \
    nmap \
    whois \
    dnsutils \
    git \
    curl \
    wget \
    netcat-traditional \
    openssl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy the server code
COPY osint_server.py .

# Create non-root user (commented out per requirements)
# RUN useradd -m -u 1000 mcpuser && \
#     chown -R mcpuser:mcpuser /app

# Switch to non-root user (commented out per requirements)
# USER mcpuser

# Run the server
CMD ["python", "osint_server.py"]