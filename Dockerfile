FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/webwatch ./cmd/webwatch && mkdir /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/webwatch /webwatch
COPY --from=build --chown=nonroot:nonroot /out/data /data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/webwatch", "-addr=0.0.0.0:8080", "-db=/data/webwatch.db"]
