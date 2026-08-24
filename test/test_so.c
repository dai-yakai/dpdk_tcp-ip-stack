#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

static void die(const char *msg)
{
    perror(msg);
    exit(EXIT_FAILURE);
}

static int run_tcp_client(const char *ip, int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        die("socket");
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        die("inet_pton");
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        die("connect");
    }
    printf("[client] connected\n");

    const char *msg = "hello-ustack";
    ssize_t n = send(fd, msg, strlen(msg), 0);
    if (n < 0) {
        die("send");
    }
    printf("[client] sent %zd bytes: %s\n", n, msg);

    char buf[1024];
    memset(buf, 0, sizeof(buf));
    n = recv(fd, buf, sizeof(buf) - 1, 0);
    if (n < 0) {
        die("recv");
    }
    printf("[client] recv %zd bytes: %s\n", n, buf);

    close(fd);
    return 0;
}

static int run_tcp_server(const char *ip, int port)
{
    int listenfd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenfd < 0) {
        die("socket");
    }

    int on = 1;
    setsockopt(listenfd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        die("inet_pton");
    }

    if (bind(listenfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        die("bind");
    }
    if (listen(listenfd, 128) < 0) {
        die("listen");
    }
    printf("[server] listening on %s:%d\n", ip, port);

    int epfd = epoll_create1(0);
    if (epfd < 0) {
        die("epoll_create1");
    }

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = listenfd;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, listenfd, &ev) < 0) {
        die("epoll_ctl listenfd");
    }

    for (;;) {
        struct epoll_event events[16];
        int nready = epoll_wait(epfd, events, 16, -1);
        if (nready < 0) {
            if (errno == EINTR) {
                continue;
            }
            die("epoll_wait");
        }

        for (int i = 0; i < nready; i++) {
            int fd = events[i].data.fd;
            if (fd == listenfd) {
                struct sockaddr_in peer;
                socklen_t peer_len = sizeof(peer);
                int connfd = accept(listenfd, (struct sockaddr *)&peer, &peer_len);
                if (connfd < 0) {
                    die("accept");
                }

                char peer_ip[64];
                inet_ntop(AF_INET, &peer.sin_addr, peer_ip, sizeof(peer_ip));
                printf("[server] accepted %s:%u fd=%d\n",
                    peer_ip, ntohs(peer.sin_port), connfd);

                memset(&ev, 0, sizeof(ev));
                ev.events = EPOLLIN;
                ev.data.fd = connfd;
                if (epoll_ctl(epfd, EPOLL_CTL_ADD, connfd, &ev) < 0) {
                    die("epoll_ctl connfd");
                }
                continue;
            }

            char buf[1024];
            memset(buf, 0, sizeof(buf));
            ssize_t nr = recv(fd, buf, sizeof(buf), 0);
            if (nr < 0) {
                die("recv");
            }
            if (nr == 0) {
                printf("[server] peer closed fd=%d\n", fd);
                epoll_ctl(epfd, EPOLL_CTL_DEL, fd, NULL);
                close(fd);
                continue;
            }

            printf("[server] recv %zd bytes: %.*s\n", nr, (int)nr, buf);
            ssize_t ns = send(fd, buf, (size_t)nr, 0);
            if (ns < 0) {
                die("send");
            }
            printf("[server] echo %zd bytes\n", ns);
        }
    }
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "usage:\n"
        "  %s server <bind-ip> <port>\n"
        "  %s client <server-ip> <port>\n",
        prog, prog);
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    const char *mode = argv[1];
    const char *ip = argv[2];
    int port = atoi(argv[3]);
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "invalid port: %s\n", argv[3]);
        return EXIT_FAILURE;
    }

    if (strcmp(mode, "server") == 0) {
        return run_tcp_server(ip, port);
    }
    if (strcmp(mode, "client") == 0) {
        return run_tcp_client(ip, port);
    }

    usage(argv[0]);
    return EXIT_FAILURE;
}
