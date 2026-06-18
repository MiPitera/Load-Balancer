#include "protocol.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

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

/* Laczy sie z balancerem po nazwie/adresie (DNS przez getaddrinfo). */
static int connect_balancer(const char *host, const char *port)
{
    struct addrinfo hints = {
        .ai_family = AF_INET,
        .ai_socktype = SOCK_STREAM,
    };
    struct addrinfo *res;

    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0) {
        fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(rc));
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0)
        perror("connect");
    return fd;
}

/* Nazwa uslugi -> numer; zwraca 0 gdy nieznana. */
static uint16_t svc_by_name(const char *name)
{
    if (!strcmp(name, "echo"))
        return SVC_ECHO;
    if (!strcmp(name, "daytime") || !strcmp(name, "time"))
        return SVC_DAYTIME;
    if (!strcmp(name, "prime"))
        return SVC_PRIME;
    return 0;
}

static const char *svc_name(uint16_t svc)
{
    switch (svc) {
    case SVC_ECHO:    return "echo";
    case SVC_DAYTIME: return "daytime";
    case SVC_PRIME:   return "prime";
    default:          return "?";
    }
}

static void print_help(void)
{
    printf("commands: /echo /daytime /prime  | /svc <n>  | /help  | /quit\n"
           "everything else is sent to the balancer as the current service\n");
}

int main(int argc, char **argv)
{
    if (argc < 3 || argc > 4) {
        fprintf(stderr, "usage: %s <host> <port> [service]\n", argv[0]);
        return EXIT_FAILURE;
    }
    /* Usluga poczatkowa: opcjonalny argument (nazwa lub numer), domyslnie echo. */
    uint16_t service_type = SVC_ECHO;
    if (argc == 4) {
        service_type = svc_by_name(argv[3]);
        if (service_type == 0)
            service_type = parse_u16(argv[3]);
    }

    int fd = connect_balancer(argv[1], argv[2]);
    if (fd < 0)
        return EXIT_FAILURE;

    setvbuf(stdout, NULL, _IOLBF, 0); /* logi widoczne tez bez terminala */
    printf("connected to %s:%s, service=%s\n", argv[1], argv[2], svc_name(service_type));
    print_help();

    char line[TLV_MAX_PAYLOAD - sizeof(uint16_t)];
    char payload[TLV_MAX_PAYLOAD];

    while (fgets(line, sizeof(line), stdin)) {
        size_t n = strcspn(line, "\n");
        line[n] = '\0';

        /* Komendy sterujace zaczynaja sie od '/'. */
        if (line[0] == '/') {
            const char *cmd = line + 1;
            if (!strcmp(cmd, "help")) {
                print_help();
            } else if (!strcmp(cmd, "quit") || !strcmp(cmd, "exit")) {
                break;
            } else if (!strncmp(cmd, "svc ", 4)) {
                uint16_t s = parse_u16(cmd + 4);
                service_type = s;
                printf("service -> %s (%u)\n", svc_name(service_type), service_type);
            } else if (svc_by_name(cmd)) {
                service_type = svc_by_name(cmd);
                printf("service -> %s\n", svc_name(service_type));
            } else {
                fprintf(stderr, "unknown command: %s\n", line);
            }
            continue;
        }

        uint16_t st = htons(service_type);
        memcpy(payload, &st, sizeof(st));
        memcpy(payload + sizeof(st), line, n);
        if (tlv_send(fd, MSG_REQ, payload, (uint16_t)(sizeof(st) + n)) < 0) {
            perror("send");
            break;
        }

        uint16_t type, len;
        if (tlv_recv(fd, &type, payload, &len) != 1) {
            fprintf(stderr, "balancer closed connection\n");
            break;
        }
        if (type == MSG_RESP) {
            printf("%.*s\n", (int)len, payload);
        } else if (type == MSG_ERROR) {
            uint16_t code = 0;
            if (len >= sizeof(code)) {
                memcpy(&code, payload, sizeof(code));
                code = ntohs(code);
            }
            fprintf(stderr, "balancer error %u (service %u)\n", code, service_type);
        } else {
            fprintf(stderr, "unexpected message type %u\n", type);
            break;
        }
    }

    close(fd);
    return EXIT_SUCCESS;
}
