# syntax=docker/dockerfile:1
# Build: docker build -t mangaba-pqc .            (default: FIPS 140-3 module v1.26.0)
#        docker build --build-arg GOFIPS140=off .  (no frozen FIPS module)
FROM golang:1.27 AS build
ARG GOFIPS140=v1.26.0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOFIPS140=${GOFIPS140} go build -trimpath -ldflags="-s -w" -o /out/mpqc ./cmd/mpqc

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mpqc /usr/local/bin/mpqc
ENV MPQC_STORE=/data/keys
# fips140=on enables the FIPS 140-3 self-tests and approved-mode checks at runtime.
ENV GODEBUG=fips140=on
VOLUME ["/data"]
EXPOSE 8443
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/mpqc"]
CMD ["serve", "--addr", ":8443"]
