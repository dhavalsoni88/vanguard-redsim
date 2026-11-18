# Vanguard-RedSim as a GNS3 Docker node (lighter alternative to the qcow2 appliance).
# Build from the REPO ROOT:
#   docker build -f appliance/Dockerfile -t vanguard-redsim:1.0 .
#
# Then import appliance/vanguard-redsim-docker.gns3a in GNS3. GNS3's console button
# opens the web console directly (console_type http, port 8077).
FROM python:3.12-slim

# Generators that fit a container: nmap, hydra, the tcpreplay suite. (flightsim,
# Impacket/NetExec can be added here or installed at runtime for more coverage.)
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap hydra tcpreplay iproute2 iputils-ping curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/vanguard-redsim
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

ENV REDSIM_DATA_DIR=/var/lib/vanguard-redsim \
    REDSIM_LAB_SCOPES=192.168.10.0/24,192.168.20.0/24,10.0.0.0/8 \
    REDSIM_EGRESS_MODE=sealed \
    PYTHONUNBUFFERED=1
RUN mkdir -p /var/lib/vanguard-redsim

EXPOSE 8077
CMD ["python", "cli.py", "serve", "--host", "0.0.0.0", "--port", "8077"]
