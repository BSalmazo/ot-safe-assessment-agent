FROM debian:13.8
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    nmap python3 python3-venv && rm -rf /var/lib/apt/lists/*
COPY wheels /wheelhouse
RUN cd /wheelhouse && sha256sum --strict -c SHA256SUMS && \
    python3 -m venv /opt/otsafe && \
    /opt/otsafe/bin/pip install --no-index --find-links=/wheelhouse 'ot-safe-assessment-agent[tui]==2.0.0rc17'
COPY --chmod=0644 scripts/validate-lab-discovery.py /opt/lab/
RUN chmod 0755 /opt/lab
ENV PATH="/opt/otsafe/bin:${PATH}" HOME=/tmp XDG_CONFIG_HOME=/output
WORKDIR /output
ENTRYPOINT ["/opt/otsafe/bin/python", "/opt/lab/validate-lab-discovery.py", "/opt/otsafe/bin/otsafe"]
CMD ["--interactive"]
