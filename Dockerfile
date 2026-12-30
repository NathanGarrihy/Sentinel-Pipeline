# Sentinel with everything it runs: semgrep, trivy, checkov, syft and cosign.
#
#   docker build -t sentinel .
#   docker run --rm -v "$PWD:/code:ro" sentinel --help
#
# Versions and checksums are those of .github/actions/install-scanners; a test compares them.
# The tools are built for linux/amd64 only.

FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS base

# Each Python tool gets its own venv, because their dependencies contradict each other.
FROM base AS semgrep
COPY .github/actions/install-scanners/semgrep.txt /tmp/
RUN python -m venv /opt/semgrep \
    && /opt/semgrep/bin/pip install --no-cache-dir --require-hashes --only-binary :all: -r /tmp/semgrep.txt

FROM base AS checkov
COPY .github/actions/install-scanners/checkov.txt /tmp/
RUN python -m venv /opt/checkov \
    && /opt/checkov/bin/pip install --no-cache-dir --require-hashes --only-binary :all: -r /tmp/checkov.txt

FROM base AS downloads
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl
WORKDIR /downloads
RUN VERSION=0.69.3 \
    SHA256=1816b632dfe529869c740c0913e36bd1629cb7688bd5634f4a858c1d57c88b75 \
    && curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${VERSION}/trivy_${VERSION}_Linux-64bit.tar.gz" -o trivy.tar.gz \
    && echo "${SHA256}  trivy.tar.gz" | sha256sum --check \
    && tar -xzf trivy.tar.gz -C /usr/local/bin trivy
RUN VERSION=1.42.3 \
    SHA256=0d6be741479eddd2c8644a288990c04f3df0d609bbc1599a005532a9dff63509 \
    && curl -fsSL "https://github.com/anchore/syft/releases/download/v${VERSION}/syft_${VERSION}_linux_amd64.tar.gz" -o syft.tar.gz \
    && echo "${SHA256}  syft.tar.gz" | sha256sum --check \
    && tar -xzf syft.tar.gz -C /usr/local/bin syft
RUN VERSION=2.4.1 \
    SHA256=8b24b946dd5809c6bd93de08033bcf6bc0ed7d336b7785787c080f574b89249b \
    && curl -fsSL "https://github.com/sigstore/cosign/releases/download/v${VERSION}/cosign-linux-amd64" -o cosign \
    && echo "${SHA256}  cosign" | sha256sum --check \
    && install -m 755 cosign /usr/local/bin/cosign

FROM base AS sentinel
RUN python -m venv /opt/sentinel
WORKDIR /build
COPY requirements.txt .
COPY .github/build-tools/requirements.txt build-tools.txt
RUN /opt/sentinel/bin/pip install --no-cache-dir --require-hashes -r requirements.txt -r build-tools.txt
COPY pyproject.toml .
COPY src src
RUN /opt/sentinel/bin/pip install --no-cache-dir --no-deps --no-build-isolation .

FROM base
# There is no git here on purpose: a repository's own settings can make git run commands, and
# the repository in /code is the thing that is not trusted.
COPY --from=semgrep /opt/semgrep /opt/semgrep
COPY --from=checkov /opt/checkov /opt/checkov
COPY --from=downloads /usr/local/bin/trivy /usr/local/bin/syft /usr/local/bin/cosign /usr/local/bin/
COPY --from=sentinel /opt/sentinel /opt/sentinel
# Any user may write to /cache, so that `docker run --user` works with every user id.
RUN ln -s /opt/semgrep/bin/semgrep /opt/checkov/bin/checkov /opt/sentinel/bin/sentinel /usr/local/bin/ \
    && mkdir -m 1777 /cache
# The policy that judges if no other one is mounted over it. Never the one in /code.
WORKDIR /policy
COPY sentinel.yaml .semgrep.yml .trivy-secrets.yml ./
# Trivy keeps its vulnerability database in /cache. It is fetched at scan time, so that it is
# current. HOME is elsewhere, because semgrep writes a settings file there that no other user can
# read: in a volume that two users share, it would crash for the second.
ENV HOME=/tmp TRIVY_CACHE_DIR=/cache/trivy
USER 65532:65532
HEALTHCHECK NONE
ENTRYPOINT ["sentinel"]
