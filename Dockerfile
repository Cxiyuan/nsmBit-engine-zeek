# syntax=docker/dockerfile:1

ARG ZEEK_VERSION=9.0.1

FROM zeek/zeek:${ZEEK_VERSION}

# Re-declare the build argument after FROM so it can be used by the labels.
ARG ZEEK_VERSION

LABEL org.opencontainers.image.title="engine-zeek" \
      org.opencontainers.image.description="nsmBit Zeek analysis engine image based on the official Zeek ${ZEEK_VERSION}" \
      org.opencontainers.image.source="https://github.com/Cxiyuan/nsmBit-engine-zeek" \
      org.opencontainers.image.base.name="docker.io/zeek/zeek:${ZEEK_VERSION}"

# Zeek writes its logs to the process working directory. Prepare a dedicated
# logs directory so deployments can mount a volume there for persistence.
RUN mkdir -p /usr/local/zeek/logs /usr/local/zeek/share/zeek/site

COPY docker/site/local.zeek /usr/local/zeek/share/zeek/site/local.zeek

COPY docker/entrypoint.sh /usr/local/bin/engine-zeek-entrypoint.sh
RUN chmod 0755 /usr/local/bin/engine-zeek-entrypoint.sh

WORKDIR /usr/local/zeek/logs

# Zeek's default communication port; only needed in cluster mode.
EXPOSE 47760/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/usr/local/zeek/bin/zeek", "-v"]

# The official zeek/zeek image has no custom ENTRYPOINT and defaults to
# CMD ["bash"], so both are set explicitly here. An empty CMD clears the
# inherited bash default; the entrypoint decides how to run Zeek.
#
# Capturing from a SPAN interface requires host networking plus NET_RAW
# (and typically NET_ADMIN), for example:
#   docker run --rm --network host --cap-add NET_RAW --cap-add NET_ADMIN engine-zeek
# The image intentionally keeps the base image's default root user; no user is
# created and no file capabilities are added.
ENTRYPOINT ["/usr/local/bin/engine-zeek-entrypoint.sh"]
CMD []
