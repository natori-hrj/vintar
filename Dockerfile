FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

ARG TARGETPLATFORM
COPY --chmod=0555 ${TARGETPLATFORM}/vintar /usr/local/bin/vintar
COPY --chmod=0444 LICENSE /usr/share/doc/vintar/LICENSE
COPY --chmod=0444 internal/authorization/hostname_tables.LICENSE /usr/share/doc/vintar/hostname_tables.LICENSE

WORKDIR /workspace
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/vintar"]
