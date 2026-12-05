# DriftGuard benchmark fixture (TerraGoat-equivalent).
#
# Vulnerability: an image that runs as root, ships a private key, bakes a
# secret into the environment, installs packages as root, and floats on the
# mutable "latest" tag.
# Intended rules: DG014 (mutable latest tag), DG006 (USER root),
# DG013 (secret in ENV), DG007 (ADD secret-like file),
# DG015 (root package install without dropping privileges).
# Expected findings: DG006 x1, DG007 x1, DG013 x1, DG014 x1, DG015 x1.

FROM ubuntu:latest

USER root

ENV DB_PASSWORD=benchmark-not-a-real-password

ADD id_rsa /root/.ssh/id_rsa

RUN apt-get install -y curl

CMD ["bash"]