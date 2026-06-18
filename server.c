#include "protocol.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Bufor pierscieniowy zakonczonych zadan do metryki obciazenia (kroczace
 * okno LOAD_WINDOW_S). Kazdy wpis: moment zakonczenia + czas obslugi.
 * compute_load sumuje czasy z wpisow swiezszych niz okno. Zapisywany przez
 * watki polaczen, czytany przez watek glowny -> chroniony mutexem.
 * Pojemnosc z zapasem; przy przepelnieniu nadpisywany najstarszy wpis. */
#define LOAD_RING 4096
struct req_event {
    double end; /* moment zakonczenia (CLOCK_MONOTONIC, s) */
    double dur; /* czas obslugi (s) */
};
static struct req_event req_ring[LOAD_RING];
static size_t req_head, req_count; /* indeks nastepnego wpisu, liczba waznych */
static pthread_mutex_t req_lock = PTHREAD_MUTEX_INITIALIZER;

static void die(const char *msg)
{
    perror(msg);
    exit(EXIT_FAILURE);
}

static uint16_t parse_u16(const char *s)
{
    char *end;
    long v = strtol(s, &end, 10);

    if (*end != '\0' || v < 1 || v > UINT16_MAX) {
        fprintf(stderr, "invalid value: %s\n", s);
        exit(EXIT_FAILURE);
    }
    return (uint16_t)v;
}

static time_t mono_sec(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

static double mono_now(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* Dopisuje zakonczone zadanie do bufora pierscieniowego. */
static void record_request(double dur)
{
    pthread_mutex_lock(&req_lock);
    req_ring[req_head].end = mono_now();
    req_ring[req_head].dur = dur;
    req_head = (req_head + 1) % LOAD_RING;
    if (req_count < LOAD_RING)
        req_count++;
    pthread_mutex_unlock(&req_lock);
}

/* Obciazenie: suma czasow obslugi zadan zakonczonych w ostatnich
 * LOAD_WINDOW_S sekundach / LOAD_WINDOW_S = kroczace uzycie [0,1].
 * Zwraca wartosc * LOAD_SCALE. */
static uint32_t compute_load(void)
{
    double cutoff = mono_now() - LOAD_WINDOW_S;
    double busy = 0.0;

    pthread_mutex_lock(&req_lock);
    for (size_t i = 0; i < req_count; i++) {
        /* od najnowszego wstecz; pierwszy za oknem konczy przeglad */
        size_t idx = (req_head + LOAD_RING - 1 - i) % LOAD_RING;
        if (req_ring[idx].end < cutoff)
            break;
        busy += req_ring[idx].dur;
    }
    pthread_mutex_unlock(&req_lock);

    double util = busy / LOAD_WINDOW_S;
    if (util > 1.0)
        util = 1.0;
    return (uint32_t)(util * LOAD_SCALE);
}

static int listen_socket(int protocol, uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, protocol);
    if (fd < 0)
        return -1;

    /* Nasluch nieblokujacy: accept() po POLLIN nigdy nie zablokuje
     * watku glownego (spurious wakeup, zerwane polaczenie). */
    fcntl(fd, F_SETFL, O_NONBLOCK);

    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_port = htons(port),
    };
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        listen(fd, SOMAXCONN) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void send_announce(int fd, const struct sockaddr_in *group,
                          const struct msg_announce *ann, uint16_t ann_len)
{
    char pkt[sizeof(struct tlv_hdr) + sizeof(struct msg_announce) +
             MAX_SERVICES * sizeof(uint16_t)];
    struct tlv_hdr hdr = { htons(MSG_ANNOUNCE), htons(ann_len) };

    memcpy(pkt, &hdr, sizeof(hdr));
    memcpy(pkt + sizeof(hdr), ann, ann_len);

    if (sendto(fd, pkt, sizeof(hdr) + ann_len, 0,
               (const struct sockaddr *)group, sizeof(*group)) < 0)
        perror("sendto announce");
}

/* Health-check: jedna wymiana req/resp na polaczenie SCTP, potem zamkniecie.
 * Obslugiwany w watku glownym - szybki, nie blokuje sie na uslugach. */
static void handle_health(int listen_fd)
{
    int fd = accept(listen_fd, NULL, NULL);
    if (fd < 0)
        return;

    struct timeval tv = { HEALTHCHECK_TIMEOUT_S, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint16_t type, len;
    char payload[TLV_MAX_PAYLOAD];

    if (tlv_recv(fd, &type, payload, &len) == 1 && type == MSG_HEALTH_REQ) {
        struct msg_health_resp resp = { HEALTH_OK, htonl(compute_load()) };
        tlv_send(fd, MSG_HEALTH_RESP, &resp, sizeof(resp));
    }
    close(fd);
}

static bool is_prime(unsigned long n)
{
    if (n < 2)
        return false;
    if (n % 2 == 0)
        return n == 2;
    for (unsigned long i = 3; i * i <= n; i += 2)
        if (n % i == 0)
            return false;
    return true;
}

/* Realizuje wybrana usluge. Zwraca dlugosc odpowiedzi (>=0) lub -1. */
static int run_service(uint16_t svc, const char *data, uint16_t dlen,
                       char *out, size_t outsz, unsigned *seed)
{
    switch (svc) {
    case SVC_ECHO:
        memcpy(out, data, dlen);
        return dlen;

    case SVC_DAYTIME: {
        useconds_t us = 500000 + (useconds_t)(rand_r(seed) % 500001); /* 0.5-1.0 s */
        usleep(us);

        time_t now = time(NULL);
        char tbuf[64];
        ctime_r(&now, tbuf);
        tbuf[strcspn(tbuf, "\n")] = '\0';
        int r = snprintf(out, outsz, "%s", tbuf);
        return r < (int)outsz ? r : (int)outsz - 1;
    }

    case SVC_PRIME: {
        double target = 2.0 + (rand_r(seed) % 1001) / 1000.0; /* 2.0-3.0 s */
        struct timespec start, now;
        clock_gettime(CLOCK_MONOTONIC, &start);

        unsigned long count = 0, largest = 0;
        for (unsigned long cand = 2; ; cand++) {
            if (is_prime(cand)) {
                count++;
                largest = cand;
            }
            if ((cand & 0x3FF) == 0) { /* sprawdzaj czas co 1024 kandydatow */
                clock_gettime(CLOCK_MONOTONIC, &now);
                double el = (now.tv_sec - start.tv_sec) +
                            (now.tv_nsec - start.tv_nsec) / 1e9;
                if (el >= target)
                    break;
            }
        }
        int r = snprintf(out, outsz, "primes=%lu largest=%lu in %.2fs",
                         count, largest, target);
        return r < (int)outsz ? r : (int)outsz - 1;
    }

    default: {
        int r = snprintf(out, outsz, "unknown service %u", svc);
        return r < (int)outsz ? r : (int)outsz - 1;
    }
    }
}

/* Watek obslugi jednego trwalego polaczenia (sticky session z balancera):
 * petla MSG_REQ -> usluga -> MSG_RESP, az do rozlaczenia. */
static void *handle_connection(void *arg)
{
    int fd = *(int *)arg;
    free(arg);

    unsigned seed = (unsigned)(time(NULL) ^ (uintptr_t)pthread_self());

    for (;;) {
        uint16_t type, len;
        char payload[TLV_MAX_PAYLOAD];

        if (tlv_recv(fd, &type, payload, &len) != 1)
            break;
        if (type != MSG_REQ || len < sizeof(uint16_t))
            break;

        uint16_t svc;
        memcpy(&svc, payload, sizeof(svc));
        svc = ntohs(svc);

        double t0 = mono_now();
        char resp[TLV_MAX_PAYLOAD];
        int rlen = run_service(svc, payload + sizeof(svc),
                               len - sizeof(svc), resp, sizeof(resp), &seed);
        record_request(mono_now() - t0);

        if (rlen < 0 || tlv_send(fd, MSG_RESP, resp, (uint16_t)rlen) != 0)
            break;
    }

    close(fd);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 4 || argc > 3 + MAX_SERVICES) {
        fprintf(stderr, "usage: %s <tcp_port> <sctp_port> <service>... (max %d uslug)\n",
                argv[0], MAX_SERVICES);
        return EXIT_FAILURE;
    }
    uint16_t tcp_port = parse_u16(argv[1]);
    uint16_t sctp_port = parse_u16(argv[2]);
    int n_services = argc - 3;

    int sctp_fd = listen_socket(IPPROTO_SCTP, sctp_port);
    if (sctp_fd < 0)
        die("sctp listen");
    int tcp_fd = listen_socket(0, tcp_port);
    if (tcp_fd < 0)
        die("tcp listen");
    int ann_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ann_fd < 0)
        die("udp socket");

    struct sockaddr_in group = {
        .sin_family = AF_INET,
        .sin_port = htons(MCAST_PORT),
    };
    if (inet_pton(AF_INET, MCAST_GROUP, &group.sin_addr) != 1)
        die("inet_pton");

    char ann_buf[sizeof(struct msg_announce) + MAX_SERVICES * sizeof(uint16_t)];
    struct msg_announce *ann = (struct msg_announce *)ann_buf;
    ann->tcp_port = htons(tcp_port);
    ann->sctp_port = htons(sctp_port);
    for (int i = 0; i < n_services; i++)
        ann->services[i] = htons(parse_u16(argv[3 + i]));
    uint16_t ann_len = (uint16_t)(sizeof(*ann) + n_services * sizeof(uint16_t));

    /* SIGPIPE ignorowany - bledy wysylki obslugiwane przez errno. */
    signal(SIGPIPE, SIG_IGN);

    printf("server: tcp=%u sctp=%u services=", tcp_port, sctp_port);
    for (int i = 0; i < n_services; i++)
        printf("%s%u", i ? "," : "", ntohs(ann->services[i]));
    putchar('\n');

    time_t next_announce = 0;

    for (;;) {
        time_t now = mono_sec();
        if (now >= next_announce) {
            send_announce(ann_fd, &group, ann, ann_len);
            next_announce = now + ANNOUNCE_INTERVAL_S;
        }

        struct pollfd pfds[2] = {
            { sctp_fd, POLLIN, 0 },
            { tcp_fd, POLLIN, 0 },
        };

        int rc = poll(pfds, 2, (int)(next_announce - now) * 1000);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            die("poll");
        }

        if (pfds[0].revents & POLLIN)
            handle_health(sctp_fd);

        if (pfds[1].revents & POLLIN) {
            int fd = accept(tcp_fd, NULL, NULL);
            if (fd < 0)
                continue;

            int *arg = malloc(sizeof(int));
            pthread_t tid;
            if (!arg ||
                pthread_create(&tid, NULL, handle_connection, arg) != 0) {
                free(arg);
                close(fd);
                continue;
            }
            *arg = fd;
            pthread_detach(tid);
        }
    }
}
