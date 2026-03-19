FROM ubuntu:22.04

RUN apt-get update && apt-get install -y \
    clang \
    llvm \
    libbpf-dev \
    linux-tools-common \
    linux-tools-generic \
    linux-headers-generic \
    gcc-multilib \
    curl \
    ca-certificates \
    librdkafka-dev \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

RUN curl -LO https://go.dev/dl/go1.24.0.linux-amd64.tar.gz && \
    tar -C /usr/local -xzf go1.24.0.linux-amd64.tar.gz && \
    rm go1.24.0.linux-amd64.tar.gz
ENV PATH=$PATH:/usr/local/go/bin:/root/go/bin

WORKDIR /app

COPY . .

RUN go mod init github.com/yourusername/ebpf-kafka-monitor 2>/dev/null || true && \
    go get github.com/cilium/ebpf@v0.21.0 && \
    go get github.com/confluentinc/confluent-kafka-go/v2/kafka@v2.3.0 && \
    go mod tidy

RUN go install github.com/cilium/ebpf/cmd/bpf2go@v0.21.0

RUN go generate ./...

RUN go build -o /app/monitor ./cmd/monitor

RUN echo '#!/bin/bash' > /entrypoint.sh && \
    echo 'echo "Запуск eBPF Kafka Monitor"' >> /entrypoint.sh && \
    echo 'echo "Проверка /sys/kernel/debug..."' >> /entrypoint.sh && \
    echo 'if [ ! -d /sys/kernel/debug ]; then' >> /entrypoint.sh && \
    echo '    echo " /sys/kernel/debug не найден, монтируем..."' >> /entrypoint.sh && \
    echo '    mount -t debugfs none /sys/kernel/debug 2>/dev/null || true' >> /entrypoint.sh && \
    echo 'fi' >> /entrypoint.sh && \
    echo 'echo "Запуск монитора..."' >> /entrypoint.sh && \
    echo 'exec /app/monitor' >> /entrypoint.sh && \
    chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]