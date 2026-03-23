.PHONY: help generate build run docker-build docker-run clean

PROJECT_NAME := ebpf-kafka-monitor
DOCKER_IMAGE := $(PROJECT_NAME):latest


generate:
	go generate ./...

build: generate
	go build -o bin/monitor ./cmd/monitor

run: build
	sudo ./bin/monitor

docker-build:
	docker build -t $(DOCKER_IMAGE) .

docker-run: docker-build
	docker-compose up -d

docker-down:
	docker-compose down -v

clean:
	rm -rf bin/
	rm -f cmd/monitor/bpf_bpfel.go
	docker-compose down -v 2>/dev/null || true