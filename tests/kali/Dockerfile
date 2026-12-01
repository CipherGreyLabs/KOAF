FROM kalilinux/kali-rolling
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-venv iproute2 ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src/ src/
RUN python3 -m venv /opt/scope && /opt/scope/bin/pip install --no-cache-dir .
COPY tests/kali/smoke.py /opt/smoke.py
ENV PYTHONDONTWRITEBYTECODE=1
USER 65534:65534
WORKDIR /tmp
ENTRYPOINT ["/opt/scope/bin/python", "/opt/smoke.py"]
