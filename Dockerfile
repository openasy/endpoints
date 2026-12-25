# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM ghcr.io/openasy/base-build:0.1.0 AS build
COPY . .
RUN --mount=type=cache,target=/root/.npm openasy-build osquery

# Node runs the TypeScript sources directly; only production dependencies are copied. Endpoints only listens: osquery
# on each device connects to it, and it never connects to a device, so it needs no shell and no other tool (ADR 0065).
FROM ghcr.io/openasy/base:0.1.0
COPY --from=build /out /
# Everything that is written goes to /data, so the root filesystem can be read-only (ADR 0022).
ENV ENDPOINTS_DB=/data/endpoints.db
VOLUME /data
EXPOSE 8080
