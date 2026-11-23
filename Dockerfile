FROM golang:1.27-trixie@sha256:47667934874913a449b96faa7ef4777fa285d9ec29126ee80ed61c45b7cccf0e AS golang-builder
LABEL version="1.0"

WORKDIR /go/src/app
COPY . .

RUN go mod download
RUN CGO_ENABLED=0 go build -o /go/bin/app .

FROM registry.opencode.de/oci-community/images/zendis/static:1.0.0-rc.8-minimal@sha256:c089c4ad490bbde56f89b101d9d2a6c6c19535843fc57b980ef23c0070e2b2d5

USER 53111

WORKDIR /

COPY --chown=53111:53111 --from=golang-builder /go/bin/app /

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/app", "healthcheck"]

CMD ["/app"]
