CC      = gcc
CFLAGS  = -Wall -Wextra -std=gnu11 -O2
LDLIBS  = -lpthread

all: loadbalancer server client

loadbalancer: loadbalancer.c protocol.c protocol.h
	$(CC) $(CFLAGS) -o $@ loadbalancer.c protocol.c $(LDLIBS)

server: server.c protocol.c protocol.h
	$(CC) $(CFLAGS) -o $@ server.c protocol.c $(LDLIBS)

client: client.c protocol.c protocol.h
	$(CC) $(CFLAGS) -o $@ client.c protocol.c $(LDLIBS)

clean:
	rm -f loadbalancer server client

.PHONY: all clean
