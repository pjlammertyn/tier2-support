# Stage 1: Build Lit + @lit-labs/signals frontend
# docker.io/library/node:22.24.0-alpine3.25
FROM docker.io/library/node@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build

# Stage 2: Build static Go tier2-console binary
# docker.io/library/golang:1.26.12-alpine3.25
FROM docker.io/library/golang@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY --from=web-builder /src/web/dist ./internal/console/web/dist
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/tier2-console ./cmd/tier2-console

# Stage 3: Minimal distroless rootless runtime
# gcr.io/distroless/static-debian12:nonroot
FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=go-builder /out/tier2-console /usr/local/bin/tier2-console
EXPOSE 443/tcp 3478/udp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/tier2-console"]
