# Build the engine-zeek container image.
#
# This target is meant for CI/build machines; it is not executed locally in
# this project. Image builds and smoke tests run in GitHub Actions.

IMAGE ?= engine-zeek
ZEEK_VERSION ?= 9.0.1
TAG ?= $(ZEEK_VERSION)
PLATFORM ?= linux/amd64

.PHONY: image

image:
	docker build --pull --platform $(PLATFORM) --build-arg ZEEK_VERSION=$(ZEEK_VERSION) -t $(IMAGE):$(TAG) -t $(IMAGE):latest .
