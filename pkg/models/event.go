package models

import (
    "encoding/json"
    "time"
)

// KafkaEvent представляет событие Kafka, захваченное eBPF
type KafkaEvent struct {
    Timestamp    time.Time `json:"timestamp"`
    Hostname     string    `json:"hostname"`
    PID          uint32    `json:"pid"`
    TID          uint32    `json:"tid"`
    UID          uint32    `json:"uid"`
    Comm         string    `json:"comm"`
    Operation    string    `json:"operation"`
    Topic        string    `json:"topic,omitempty"`
    Partition    int32     `json:"partition,omitempty"`
    Offset       int64     `json:"offset,omitempty"`
    CorrelationID int32    `json:"correlation_id,omitempty"`
    ErrorCode    int32     `json:"error_code,omitempty"`
    Bytes        uint64    `json:"bytes"`
    LatencyNs    uint64    `json:"latency_ns"`
}

// Конвертирование события в JSON
func (e *KafkaEvent) ToJSON() ([]byte, error) {
    return json.Marshal(e)
}

// FromJSON создает событие из JSON
func FromJSON(data []byte) (*KafkaEvent, error) {
    var event KafkaEvent
    err := json.Unmarshal(data, &event)
    return &event, err
}

// String возвращает строковое представление события
func (e *KafkaEvent) String() string {
    return string(e.Timestamp.Format(time.RFC3339)) + " | " +
        e.Operation + " | PID: " + string(rune(e.PID)) + " | " +
        e.Comm + " | Bytes: " + string(rune(e.Bytes))
}