#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// Он требует определений
#ifndef u64
#define u64 unsigned long long
#endif

#ifndef u32
#define u32 unsigned int
#endif

#ifndef u16
#define u16 unsigned short
#endif

#define MAX_TOPIC_LEN 128
#define MAX_OPERATION_LEN 16
#define TASK_COMM_LEN 16

// Структура события 
struct kafka_event_t {
    u64 timestamp;
    u32 pid;
    u32 tid;
    u32 uid;
    u64 latency_ns;
    u64 bytes;
    char operation[MAX_OPERATION_LEN];
    char topic[MAX_TOPIC_LEN];
    u32 partition;
    u64 offset;
    u32 correlation_id;
    u32 error_code;
    char comm[TASK_COMM_LEN];
};

// Кольцевой буфер 
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");


//Для времен
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);
    __type(value, u64);
} start_times SEC(".maps");

// Kprobe и Kretprobe для обработки сетевых записей
SEC("kprobe/sys_write")
int kprobe_sys_write(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 timestamp = bpf_ktime_get_ns();
    
    bpf_map_update_elem(&start_times, &pid, &timestamp, BPF_ANY);
    
    return 0;
}

SEC("kretprobe/sys_write")
int kretprobe_sys_write(struct pt_regs *ctx) {
    u64 end_time = bpf_ktime_get_ns();
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    u64 *start_time = bpf_map_lookup_elem(&start_times, &pid);
    if (!start_time) {
        return 0;
    }
    
    u64 latency = end_time - *start_time;
    u64 bytes = (u64)PT_REGS_RC(ctx);
    
    struct kafka_event_t *event;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        goto cleanup;
    }
    
    event->timestamp = end_time;
    event->pid = pid;
    event->tid = (u32)bpf_get_current_pid_tgid();
    event->uid = (u32)bpf_get_current_uid_gid();
    event->latency_ns = latency;
    event->bytes = bytes;
    
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    __builtin_memcpy(event->operation, "write", 6);
    
    bpf_ringbuf_submit(event, 0);
    
cleanup:
    bpf_map_delete_elem(&start_times, &pid);
    return 0;
}

// Kprobe для сетевых операций
SEC("kprobe/tcp_sendmsg")
int kprobe_tcp_sendmsg(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 timestamp = bpf_ktime_get_ns();
    
    bpf_map_update_elem(&start_times, &pid, &timestamp, BPF_ANY);
    
    return 0;
}

// Kretprobe для завершения сетевых операций
SEC("kretprobe/tcp_sendmsg")
int kretprobe_tcp_sendmsg(struct pt_regs *ctx) {
    u64 end_time = bpf_ktime_get_ns();
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    u64 *start_time = bpf_map_lookup_elem(&start_times, &pid);
    if (!start_time) {
        return 0;
    }
    
    u64 latency = end_time - *start_time;
    u64 bytes = (u64)PT_REGS_RC(ctx);
    
    struct kafka_event_t *event;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        goto cleanup;
    }
    
    event->timestamp = end_time;
    event->pid = pid;
    event->tid = (u32)bpf_get_current_pid_tgid();
    event->uid = (u32)bpf_get_current_uid_gid();
    event->latency_ns = latency;
    event->bytes = bytes;
    
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    __builtin_memcpy(event->operation, "tcp_send", 9);
    
    bpf_ringbuf_submit(event, 0);
    
cleanup:
    bpf_map_delete_elem(&start_times, &pid);
    return 0;
}

//эта строка нужна потому что создатели технологии вшили проверку на лицензию. если удалить то оно выдает ошибку типа "this program is not licensed under GPL" 
char LICENSE[] SEC("license") = "GPL";