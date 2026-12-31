# The demo app. Its base is that of Sentinel's own image; a test compares them.
#
#   docker build -t demo demo
#   docker run --rm -p 8080:8080 demo

FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPY app.py /app/
USER 65532:65532
EXPOSE 8080
HEALTHCHECK NONE
ENTRYPOINT ["python", "-I", "/app/app.py"]
