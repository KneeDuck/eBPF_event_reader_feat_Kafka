package kafka

import (
    "context"
    "fmt"
    "log"
    "time"

    "github.com/confluentinc/confluent-kafka-go/v2/kafka"
    "github.com/yourusername/ebpf-kafka-monitor/pkg/models"
)

type Config struct {
    Brokers      string
    Topic        string
    BatchSize    int
    BatchTimeout time.Duration
    MaxRetries   int
}

type Producer struct {
    producer *kafka.Producer
    config   *Config
    events   chan *models.KafkaEvent
    done     chan struct{}
}

func NewProducer(cfg *Config) (*Producer, error) {
    configMap := &kafka.ConfigMap{
        "bootstrap.servers":       cfg.Brokers,
        "acks":                    "all",
        "retries":                  cfg.MaxRetries,
        "batch.size":               cfg.BatchSize * 1024, // в байтах
        "linger.ms":                int(cfg.BatchTimeout.Milliseconds()), // ИСПРАВЛЕНО
        "compression.type":         "snappy",
        "enable.idempotence":       true,
        "message.send.max.retries": cfg.MaxRetries,
        "queue.buffering.max.messages": 100000,
        "go.batch.producer":           true,
    }

    p, err := kafka.NewProducer(configMap)
    if err != nil {
        return nil, fmt.Errorf("failed to create producer: %w", err)
    }

    return &Producer{
        producer: p,
        config:   cfg,
        events:   make(chan *models.KafkaEvent, 10000),
        done:     make(chan struct{}),
    }, nil
}

func (p *Producer) Start(ctx context.Context) {
    go p.handleDeliveryReports()
    go p.processEvents(ctx)
    log.Println("Kafka producer started")
}

func (p *Producer) Send(event *models.KafkaEvent) {
    select {
    case p.events <- event:
    default:
        log.Printf("Warning: event channel full, dropping event from PID %d", event.PID)
    }
}

func (p *Producer) processEvents(ctx context.Context) {
    for {
        select {
        case <-ctx.Done():
            log.Println("Flushing remaining messages...")
            p.producer.Flush(5000)
            close(p.done)
            return

        case event := <-p.events:
            data, err := event.ToJSON()
            if err != nil {
                log.Printf("Error marshaling event: %v", err)
                continue
            }

            msg := &kafka.Message{
                TopicPartition: kafka.TopicPartition{
                    Topic:     &p.config.Topic,
                    Partition: kafka.PartitionAny,
                },
                Value: data,
                Key:   []byte(fmt.Sprintf("%d", event.PID)),
                Headers: []kafka.Header{
                    {Key: "event_type", Value: []byte(event.Operation)},
                    {Key: "hostname", Value: []byte(event.Hostname)},
                    {Key: "timestamp", Value: []byte(event.Timestamp.Format(time.RFC3339))},
                },
                Timestamp: event.Timestamp,
            }

            err = p.producer.Produce(msg, nil)
            if err != nil {
                log.Printf("Failed to queue message: %v", err)
            }
        }
    }
}

func (p *Producer) handleDeliveryReports() {
    for e := range p.producer.Events() {
        switch ev := e.(type) {
        case *kafka.Message:
            if ev.TopicPartition.Error != nil {
                log.Printf("Failed to deliver message: %v", ev.TopicPartition.Error)
            } else {
                log.Printf("Message delivered to %v at offset %v",
                    ev.TopicPartition, ev.TopicPartition.Offset)
            }
        }
    }
}

func (p *Producer) Close() {
    log.Println("Closing Kafka producer...")
    close(p.events)
    <-p.done
    p.producer.Close()
    log.Println("Kafka producer closed")
}