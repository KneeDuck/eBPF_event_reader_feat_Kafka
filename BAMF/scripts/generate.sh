#!/bin/bash

echo "Generating eBPF code..."
go generate ./cmd/monitor

if [ $? -eq 0 ]; then
    echo "generate success"
else
    echo "generate fail"
    exit 1
fi