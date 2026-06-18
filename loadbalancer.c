#include "protocol.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/sctp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#define MAX_BACKENDS 32

struct backend {
    struct in_addr ip;
    uint16_t tcp_port;
    uint16_t sctp_port;
    uint16_t services[MAX_SERVICES];
    size_t   n_services;
    uint32_t load;       /* z ostatniego MSG_HEALTH_RESP, [0, LOAD_SCALE] */
    int      fail_count; /* kolejne nieudane health-checki */
    bool     alive;
};

/* Wspoldzielony rejestr wezlow; chroniony mutexem, modyfikowany przez
 * watek glowny (announce), watki klientow (routing) i watek health-check. */
static struct backend backends[MAX_BACKENDS];
static size_t backend_count;
static pthread_mutex_t backend_lock = PTHREAD_MUTEX_INITIALIZER;

/* Flaga zakonczenia ustawiana przez handler sygnalow. */
static volatile sig_atomic_t running = 1;

/* ------------------------------------------------------------------ */
/*  Obsluga sygnalow                                                  */
/* ------------------------------------------------------------------ */

static void sig_handler(int sig)
{
    if (sig == SIGTERM || sig == SIGINT)
        running = 0;
}

static void setup_signals(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* bez SA_RESTART - poll zwroci EINTR */

    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    /* SIGPIPE ignorowany - bledy wysylki obslugiwane przez errno */
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);
}

/* ------------------------------------------------------------------ */
/*  Tryb demona                                                       */
/* ------------------------------------------------------------------ */

static void daemonize(void)
{
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        exit(EXIT_FAILURE);
    }
    if (pid > 0)
        _exit(EXIT_SUCCESS); /* rodzic konczy */

    if (setsid() < 0) {
        perror("setsid");
        exit(EXIT_FAILURE);
    }

    /* Drugi fork zapobiega ponownemu przydzieleniu terminala. */
    pid = fork();
    if (pid < 0) {
        perror("fork2");
        exit(EXIT_FAILURE);
    }
    if (pid > 0)
        _exit(EXIT_SUCCESS);

    umask(0);
    if (chdir("/") < 0) {
        perror("chdir");
        exit(EXIT_FAILURE);
    }

    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);
    open("/dev/null", O_RDONLY); /* fd 0 */
    open("/dev/null", O_WRONLY); /* fd 1 */
    open("/dev/null", O_WRONLY); /* fd 2 */
}

/* ------------------------------------------------------------------ */
/*  Gniazda: multicast i TCP listener                                 */
/* ------------------------------------------------------------------ */

static void die(const char *msg)
{
    syslog(LOG_ERR, "%s: %s", msg, strerror(errno));
    exit(EXIT_FAILURE);
}

static int mcast_socket(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;

    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_port = htons(MCAST_PORT),
    };
    struct ip_mreq mreq = { .imr_interface.s_addr = htonl(INADDR_ANY) };

    if (inet_pton(AF_INET, MCAST_GROUP, &mreq.imr_multiaddr) != 1 ||
        bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int tcp_listen_socket(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    /* Nasluch nieblokujacy: accept() po POLLIN nie zablokuje watku glownego. */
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

/* ------------------------------------------------------------------ */
/*  Multicast announce                                                */
/* ------------------------------------------------------------------ */

static void handle_announce(int fd)
{
    char buf[sizeof(struct tlv_hdr) + TLV_MAX_PAYLOAD];
    struct sockaddr_in src;
    socklen_t slen = sizeof(src);

    ssize_t n = recvfrom(fd, buf, sizeof(buf), 0,
                         (struct sockaddr *)&src, &slen);
    if (n < (ssize_t)sizeof(struct tlv_hdr))
        return;

    struct tlv_hdr hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    uint16_t len = ntohs(hdr.length);

    if (ntohs(hdr.type) != MSG_ANNOUNCE ||
        (size_t)n != sizeof(hdr) + len ||
        len < sizeof(struct msg_announce) ||
        (len - sizeof(struct msg_announce)) % sizeof(uint16_t) != 0)
        return;

    size_t n_services = (len - sizeof(struct msg_announce)) / sizeof(uint16_t);
    if (n_services == 0 || n_services > MAX_SERVICES)
        return;

    const struct msg_announce *ann = (const void *)(buf + sizeof(hdr));
    uint16_t tcp_port = ntohs(ann->tcp_port);

    pthread_mutex_lock(&backend_lock);

    for (size_t i = 0; i < backend_count; i++) {
        struct backend *b = &backends[i];
        if (b->ip.s_addr == src.sin_addr.s_addr && b->tcp_port == tcp_port) {
            b->alive = true; /* znany wezel: announce jako keep-alive */
            pthread_mutex_unlock(&backend_lock);
            return;
        }
    }

    if (backend_count == MAX_BACKENDS) {
        pthread_mutex_unlock(&backend_lock);
        syslog(LOG_WARNING, "backend pool full, ignoring %s:%u",
               inet_ntoa(src.sin_addr), tcp_port);
        return;
    }

    struct backend *b = &backends[backend_count++];
    *b = (struct backend){
        .ip = src.sin_addr,
        .tcp_port = tcp_port,
        .sctp_port = ntohs(ann->sctp_port),
        .n_services = n_services,
        .alive = true,
    };

    char svc[MAX_SERVICES * 7];
    size_t off = 0;
    for (size_t i = 0; i < n_services; i++) {
        b->services[i] = ntohs(ann->services[i]);
        off += (size_t)snprintf(svc + off, sizeof(svc) - off, "%s%u",
                                i ? "," : "", b->services[i]);
    }

    pthread_mutex_unlock(&backend_lock);

    syslog(LOG_INFO, "node joined: %s tcp=%u sctp=%u services=%s",
           inet_ntoa(src.sin_addr), tcp_port, b->sctp_port, svc);
}

/* ------------------------------------------------------------------ */
/*  Routing per zadanie                                               */
/* ------------------------------------------------------------------ */

/* Wybor zywego backendu o najmniejszym load, ktorego services[] zawiera
 * service_type, z pominieciem indeksow w tried[]. Wpisy w backends[] nie
 * sa nigdy usuwane, wiec indeks jest stabilnym identyfikatorem wezla.
 * Zwraca indeks (kopia wpisu przez *out) lub -1 gdy brak kandydata. */
static int route_request(uint16_t service_type, const int *tried,
                         size_t n_tried, struct backend *out)
{
    int best = -1;

    pthread_mutex_lock(&backend_lock);

    for (size_t i = 0; i < backend_count; i++) {
        struct backend *b = &backends[i];
        if (!b->alive)
            continue;

        bool skip = false;
        for (size_t k = 0; k < n_tried; k++)
            if (tried[k] == (int)i) {
                skip = true;
                break;
            }
        if (skip)
            continue;

        bool has_svc = false;
        for (size_t j = 0; j < b->n_services; j++)
            if (b->services[j] == service_type) {
                has_svc = true;
                break;
            }
        if (!has_svc)
            continue;

        if (best < 0 || b->load < backends[best].load)
            best = (int)i;
    }

    if (best >= 0)
        *out = backends[best];

    pthread_mutex_unlock(&backend_lock);
    return best;
}

/* Blokujace polaczenie TCP z backendem. Zwraca fd lub -1. */
static int connect_backend(const struct backend *b)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr   = b->ip,
        .sin_port   = htons(b->tcp_port),
    };
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Oznacza wezel jako martwy (po nieudanym connect / zerwaniu w trakcie).
 * Health-check przywroci go, gdy znow zacznie odpowiadac. */
static void mark_dead(int idx)
{
    pthread_mutex_lock(&backend_lock);
    if (idx >= 0 && (size_t)idx < backend_count)
        backends[idx].alive = false;
    pthread_mutex_unlock(&backend_lock);
}

/* ------------------------------------------------------------------ */
/*  Watek klienta: per zadanie routing + forward do backendu          */
/* ------------------------------------------------------------------ */

/* Realizuje jedno zadanie z failoverem: probuje kolejne zywe backendy
 * danej uslugi az do udanej wymiany req/resp. Zwraca 0 gdy odpowiedz
 * (lub MSG_ERROR) wyslano do klienta, -1 gdy klient ma byc zamkniety. */
static int serve_request(int cfd, uint16_t service_type,
                         const char *req, uint16_t req_len)
{
    int tried[MAX_BACKENDS];
    size_t n_tried = 0;
    struct backend cand;
    int idx;

    while ((idx = route_request(service_type, tried, n_tried, &cand)) >= 0) {
        int bfd = connect_backend(&cand);
        if (bfd >= 0) {
            char resp[TLV_MAX_PAYLOAD];
            uint16_t rtype, rlen;

            if (tlv_send(bfd, MSG_REQ, req, req_len) == 0 &&
                tlv_recv(bfd, &rtype, resp, &rlen) == 1 &&
                rtype == MSG_RESP) {
                close(bfd);
                syslog(LOG_INFO, "req svc=%u -> %s:%u (load=%.1f%%)",
                       service_type, inet_ntoa(cand.ip), cand.tcp_port,
                       cand.load * 100.0 / LOAD_SCALE);
                return tlv_send(cfd, MSG_RESP, resp, rlen);
            }
            close(bfd); /* padl w trakcie obslugi -> failover */
        }

        syslog(LOG_WARNING, "backend %s:%u failed, failover",
               inet_ntoa(cand.ip), cand.tcp_port);
        mark_dead(idx);
        tried[n_tried++] = idx;
    }

    uint16_t err = htons(ERR_NO_BACKEND);
    syslog(LOG_WARNING, "no backend for service %u", service_type);
    return tlv_send(cfd, MSG_ERROR, &err, sizeof(err));
}

static void *handle_client(void *arg)
{
    int cfd = *(int *)arg;
    free(arg);

    for (;;) {
        uint16_t type, len;
        char payload[TLV_MAX_PAYLOAD];

        if (tlv_recv(cfd, &type, payload, &len) != 1)
            break;
        if (type != MSG_REQ || len < sizeof(uint16_t))
            break;

        uint16_t service_type;
        memcpy(&service_type, payload, sizeof(service_type));
        service_type = ntohs(service_type);

        if (serve_request(cfd, service_type, payload, len) != 0)
            break; /* klient rozlaczony */
    }

    close(cfd);
    return NULL;
}

/* ------------------------------------------------------------------ */
/*  Watek health-check (SCTP)                                         */
/* ------------------------------------------------------------------ */

static void *health_thread(void *arg)
{
    (void)arg;

    while (running) {
        sleep(HEALTHCHECK_INTERVAL_S);
        if (!running)
            break;

        struct {
            struct in_addr ip;
            uint16_t sctp_port;
            size_t   idx;
        } targets[MAX_BACKENDS];
        size_t count;

        pthread_mutex_lock(&backend_lock);
        count = backend_count;
        for (size_t i = 0; i < count; i++) {
            targets[i].ip        = backends[i].ip;
            targets[i].sctp_port = backends[i].sctp_port;
            targets[i].idx       = i;
        }
        pthread_mutex_unlock(&backend_lock);

        for (size_t i = 0; i < count; i++) {
            int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
            if (fd < 0)
                continue;

            struct timeval tv = { HEALTHCHECK_TIMEOUT_S, 0 };
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

            struct sockaddr_in addr = {
                .sin_family = AF_INET,
                .sin_addr   = targets[i].ip,
                .sin_port   = htons(targets[i].sctp_port),
            };

            bool ok = false;

            if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                if (tlv_send(fd, MSG_HEALTH_REQ, NULL, 0) == 0) {
                    uint16_t rtype, rlen;
                    char rpay[TLV_MAX_PAYLOAD];

                    if (tlv_recv(fd, &rtype, rpay, &rlen) == 1 &&
                        rtype == MSG_HEALTH_RESP &&
                        rlen >= sizeof(struct msg_health_resp)) {

                        struct msg_health_resp resp;
                        memcpy(&resp, rpay, sizeof(resp));

                        if (resp.status == HEALTH_OK) {
                            ok = true;
                            uint32_t load = ntohl(resp.load);
                            pthread_mutex_lock(&backend_lock);
                            size_t idx = targets[i].idx;
                            if (idx < backend_count) {
                                /* metryka obciazenia [0, LOAD_SCALE] -
                                 * po niej route_request wybiera backend. */
                                backends[idx].load = load;
                                backends[idx].fail_count = 0;
                                if (!backends[idx].alive) {
                                    backends[idx].alive = true;
                                    syslog(LOG_INFO, "node restored: %s:%u",
                                           inet_ntoa(backends[idx].ip),
                                           backends[idx].sctp_port);
                                }
                            }
                            pthread_mutex_unlock(&backend_lock);
                        }
                    }
                }
            }
            close(fd);

            if (!ok) {
                pthread_mutex_lock(&backend_lock);
                size_t idx = targets[i].idx;
                if (idx < backend_count) {
                    backends[idx].fail_count++;
                    if (backends[idx].fail_count >= MAX_HEALTH_FAILS &&
                        backends[idx].alive) {
                        backends[idx].alive = false;
                        syslog(LOG_WARNING, "node dead: %s:%u (fails=%d)",
                               inet_ntoa(backends[idx].ip),
                               backends[idx].sctp_port,
                               backends[idx].fail_count);
                    }
                }
                pthread_mutex_unlock(&backend_lock);
            }
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/*  main                                                              */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    bool daemon_mode = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--daemon") == 0)
            daemon_mode = true;
        else {
            fprintf(stderr, "usage: %s [-d|--daemon]\n", argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (daemon_mode)
        daemonize();

    openlog("loadbalancer", LOG_PID | (daemon_mode ? 0 : LOG_PERROR),
            LOG_DAEMON);
    setup_signals();

    int mcast_fd = mcast_socket();
    if (mcast_fd < 0)
        die("multicast socket");
    int listen_fd = tcp_listen_socket(BALANCER_PORT);
    if (listen_fd < 0)
        die("tcp listen");

    pthread_t hc_tid;
    if (pthread_create(&hc_tid, NULL, health_thread, NULL) != 0)
        die("pthread_create health");
    pthread_detach(hc_tid);

    syslog(LOG_INFO, "started: mcast %s:%u, tcp :%u%s",
           MCAST_GROUP, MCAST_PORT, BALANCER_PORT,
           daemon_mode ? " (daemon)" : "");

    while (running) {
        struct pollfd pfds[2] = {
            { mcast_fd, POLLIN, 0 },
            { listen_fd, POLLIN, 0 },
        };

        int n = poll(pfds, 2, 1000);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            die("poll");
        }

        if (pfds[0].revents & POLLIN)
            handle_announce(mcast_fd);

        if (pfds[1].revents & POLLIN) {
            int cfd = accept(listen_fd, NULL, NULL);
            if (cfd < 0)
                continue;

            int *arg = malloc(sizeof(int));
            pthread_t tid;
            if (!arg || pthread_create(&tid, NULL, handle_client, arg) != 0) {
                free(arg);
                close(cfd);
                continue;
            }
            *arg = cfd;
            pthread_detach(tid);
        }
    }

    close(mcast_fd);
    close(listen_fd);
    syslog(LOG_INFO, "shutting down");
    closelog();
    return EXIT_SUCCESS;
}
