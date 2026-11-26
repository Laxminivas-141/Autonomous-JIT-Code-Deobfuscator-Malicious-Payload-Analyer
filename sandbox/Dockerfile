FROM python:3.9-slim

# Install system dependencies required for Frida and Unicorn
RUN apt-get update && apt-get install -y \
    build-essential \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /sandbox

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the JIT extractor script
COPY jit_extractor.py .

# Entrypoint setup (in a real scenario, this would poll for new tasks)
CMD ["python", "jit_extractor.py"]
