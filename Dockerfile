# Go builds for the platform of the image on the platform of the build, without emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ARG VERSION=dev
# The platform of the image. TARGETVARIANT is the version of 32-bit ARM, such as v7.
ARG TARGETOS TARGETARCH TARGETVARIANT
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /vaydns-server ./vaydns-server
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /vaydns-client ./vaydns-client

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
