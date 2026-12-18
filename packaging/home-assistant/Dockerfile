FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates jq && rm -rf /var/lib/apt/lists/*
COPY findex-agent /usr/local/bin/findex-agent
COPY run.sh /run.sh
RUN chmod +x /run.sh /usr/local/bin/findex-agent
CMD ["/run.sh"]
