package main

import (
    "bytes"
    "context"
    "encoding/binary"
    "fmt"
    "log"
    "os"
    "os/signal"
    "syscall"
    "time"
    "github.com/cilium/ebpf/link"
    "github.com/cilium/ebpf/ringbuf"
    "github.com/cilium/ebpf/rlimit"
    "github.com/yourusername/ebpf-kafka-monitor/pkg/kafka"
    "github.com/yourusername/ebpf-kafka-monitor/pkg/models"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -D__TARGET_ARCH_x86" -target bpfel bpf ../../ebpf/kprobe_kafka.c

// Сразу признаюсь - я тот набор флагов стянул из туториала, но в большинстве своем я понимаю что там происходит

// Структура для чтения событий из eBPF (должна совпадать с struct kafka_event_t иначе будут ошибки и ничего не будет работать)
type bpfEvent struct {
    Timestamp    uint64
    Pid          uint32
    Tid          uint32
    Uid          uint32
    LatencyNs    uint64
    Bytes        uint64
    Operation    [16]byte
    Topic        [128]byte
    Partition    uint32
    Offset       uint64
    CorrelationID uint32
    ErrorCode    uint32
    Comm         [16]byte
}

type Config struct {
    KafkaBrokers  string
    KafkaTopic    string
    BatchSize     int
    BatchTimeout  time.Duration
    Hostname      string
}

func loadConfig() *Config {
    return &Config{
        KafkaBrokers:  getEnv("KAFKA_BROKERS", "kafka:9092"),
        KafkaTopic:    getEnv("KAFKA_TOPIC", "ebpf-kafka-events"),
        BatchSize:     getEnvAsInt("BATCH_SIZE", 100),
        BatchTimeout:  getEnvAsDuration("BATCH_TIMEOUT", "100ms"),
        Hostname:      getEnv("HOSTNAME", getHostname()),
    }
}

func main() {
    cfg := loadConfig()
    log.Printf("Starting eBPF Kafka Monitor with config: %+v", cfg)

    if err := rlimit.RemoveMemlock(); err != nil {
        log.Fatal(err)
    }

    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()

    producer, err := kafka.NewProducer(&kafka.Config{
        Brokers:      cfg.KafkaBrokers,
        Topic:        cfg.KafkaTopic,
        BatchSize:    cfg.BatchSize,
        BatchTimeout: cfg.BatchTimeout,
        MaxRetries:   3,
    })
    if err != nil {
        log.Fatalf("Failed to create Kafka producer: %v", err)
    }
    defer producer.Close()

    producer.Start(ctx)

    objs := &bpfObjects{}
    if err := loadBpfObjects(objs, nil); err != nil {
        log.Fatalf("Failed to load eBPF objects: %v", err)
    }
    defer objs.Close()

    // Прикрепляем kprobes
    kp1, err := link.Kprobe("sys_write", objs.KprobeSysWrite, nil)
    if err != nil {
        log.Printf("Warning: failed to attach kprobe sys_write: %v", err)
    } else {
        defer kp1.Close()
        log.Println("Attached kprobe: sys_write")
    }

    kp2, err := link.Kprobe("sys_write", objs.KretprobeSysWrite, nil)
    if err != nil {
        log.Printf("Warning: failed to attach kretprobe sys_write: %v", err)
    } else {
        defer kp2.Close()
        log.Println("Attached kretprobe: sys_write")
    }

    kp3, err := link.Kprobe("tcp_sendmsg", objs.KprobeTcpSendmsg, nil)
    if err != nil {
        log.Printf("Warning: failed to attach kprobe tcp_sendmsg: %v", err)
    } else {
        defer kp3.Close()
        log.Println("Attached kprobe: tcp_sendmsg")
    }

    kp4, err := link.Kprobe("tcp_sendmsg", objs.KretprobeTcpSendmsg, nil)
    if err != nil {
        log.Printf("Warning: failed to attach kretprobe tcp_sendmsg: %v", err)
    } else {
        defer kp4.Close()
        log.Println("Attached kretprobe: tcp_sendmsg")
    }

    // Reader для ring buffer
    reader, err := ringbuf.NewReader(objs.Events)
    if err != nil {
        log.Fatalf("Failed to create ringbuf reader: %v", err)
    }
    defer reader.Close()

    log.Println("eBPF monitor started. Waiting for events...")

    sigChan := make(chan os.Signal, 1)
    signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

    // Канал для ошибок чтобы понимать где все ломается 
    errChan := make(chan error, 1)

    go func() {
        for {
            record, err := reader.Read()
            if err != nil {
                if err == ringbuf.ErrClosed {
                    return
                }
                errChan <- err
                return
            }

            var rawEvent bpfEvent
            if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &rawEvent); err != nil {
                log.Printf("Failed to decode event: %v", err)
                continue
            }

            event := &models.KafkaEvent{
                Timestamp:    time.Unix(0, int64(rawEvent.Timestamp)),
                Hostname:     cfg.Hostname,
                PID:          rawEvent.Pid,
                TID:          rawEvent.Tid,
                UID:          rawEvent.Uid,
                Comm:         string(rawEvent.Comm[:bytes.IndexByte(rawEvent.Comm[:], 0)]),
                Operation:    string(rawEvent.Operation[:bytes.IndexByte(rawEvent.Operation[:], 0)]),
                Topic:        string(rawEvent.Topic[:bytes.IndexByte(rawEvent.Topic[:], 0)]),
                Partition:    int32(rawEvent.Partition),
                Offset:       int64(rawEvent.Offset),
                CorrelationID: int32(rawEvent.CorrelationID),
                ErrorCode:    int32(rawEvent.ErrorCode),
                Bytes:        rawEvent.Bytes,
                LatencyNs:    rawEvent.LatencyNs,
            }

            producer.Send(event)
        }
    }()

    select {
    case <-sigChan:
        log.Println("Received shutdown signal")
    case err := <-errChan:
        log.Printf("Error in event processing: %v", err)
    }

    log.Println("Shutting down...")
    cancel()
    time.Sleep(2 * time.Second)
}

// Ассорти вспомогательных функций
func getEnv(key, defaultValue string) string {
    if value := os.Getenv(key); value != "" {
        return value
    }
    return defaultValue
}

func getEnvAsInt(key string, defaultValue int) int {
    if value := os.Getenv(key); value != "" {
        var intVal int
        fmt.Sscanf(value, "%d", &intVal)
        return intVal
    }
    return defaultValue
}

func getEnvAsDuration(key string, defaultValue string) time.Duration {
    if value := os.Getenv(key); value != "" {
        d, err := time.ParseDuration(value)
        if err == nil {
            return d
        }
    }
    d, _ := time.ParseDuration(defaultValue)
    return d
}

func getHostname() string {
    hostname, err := os.Hostname()
    if err != nil {
        return "unknown"
    }
    return hostname
}