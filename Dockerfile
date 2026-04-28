FROM python:3.11-slim

LABEL description="Mini-SIEM v2 - Production-Inspired Log Intelligence Platform"

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap libpcap-dev curl \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 siem_user

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Run as non-root (use --cap-add=NET_RAW for SYN scan)
USER siem_user

EXPOSE 8501

CMD ["streamlit", "run", "dashboard/app.py", \
     "--server.address=0.0.0.0", \
     "--server.port=8501", \
     "--server.headless=true", \
     "--browser.gatherUsageStats=false"]
