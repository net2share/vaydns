FROM golang:1.27-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /vaydns-server ./vaydns-server
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /vaydns-client ./vaydns-client

# Lets the programs listen on ports below 1024 as an ordinary user. Without the
# "e", they also start where the capability is dropped.
RUN apk add --no-cache libcap-setcap && setcap cap_net_bind_service=p /vaydns-server && setcap cap_net_bind_service=p /vaydns-client

FROM alpine:3.25
RUN apk add --no-cache curl
COPY --from=build /vaydns-server /usr/local/bin/
COPY --from=build /vaydns-client /usr/local/bin/
# A new volume mounted here belongs to the user that the programs run as.
RUN install -d -o 65532 -g 65532 /keys
# A number, so that Kubernetes can tell that it is not root.
USER 65532:65532
