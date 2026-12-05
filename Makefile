# Build the engine-zeek container image.
#
# This target is meant for CI/build machines; it is not executed locally in
# this project. Image builds and smoke tests run in GitHub Actions.
#
# ZEEK_DIGEST must match ZEEK_VERSION. The Dockerfile pins the official base
# image by tag@digest; when changing ZEEK_VERSION you must provide the matching
# digest too, otherwise the tag and digest will refer to different images.

IMAGE ?= engine-zeek
ZEEK_VERSION ?= 9.0.1
ZEEK_DIGEST ?= sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0
TAG ?= $(ZEEK_VERSION)
PLATFORM ?= linux/amd64

.PHONY: image

image:
	docker build --pull --platform $(PLATFORM) --build-arg ZEEK_VERSION=$(ZEEK_VERSION) --build-arg ZEEK_DIGEST=$(ZEEK_DIGEST) -t $(IMAGE):$(TAG) -t $(IMAGE):latest .
