# Multi-stage Odoo 16.0 OCI image for HackPDM.
# Build from repository root:
#   docker build -f ci/Dockerfile --target prod -t hackpdm-odoo:16.0 .
#   docker build -f ci/Dockerfile --target ci   -t hackpdm-odoo:16.0-ci .
FROM odoo:16.0 AS base

USER root
RUN pip3 install --no-cache-dir python-magic
USER odoo

FROM base AS prod
COPY --chown=odoo:odoo addons/hackpdm /mnt/extra-addons/hackpdm

FROM prod AS ci
COPY --chown=odoo:odoo ci/seed_smoke_data.py /opt/hackpdm/seed_smoke_data.py
