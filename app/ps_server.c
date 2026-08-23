#include <arpa/inet.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include "ps_hook.h"
#include "ps_api.h"
#include "ps_epoll.h"

#define BUFER_SIZE 4096
const char* gDPDKListenIp1_uint32 = "192.168.137.225";

int ps_tcp_entry(void* arg);
int ps_udp_entry(void* arg);
int ps_epoll_entry(void* arg);
int ps_app(void* arg);

#define BUFER_SIZE 4096
int ps_udp_entry(void* arg){
    (void)arg;

    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd == -1){
        return -1;
    }

    struct sockaddr_in local_addr, client_addr;
    socklen_t client_addr_len;
    memset(&local_addr, 0, sizeof(struct sockaddr_in));

    local_addr.sin_port = htons(8888);
    local_addr.sin_family = AF_INET;
    
    inet_pton(AF_INET, gDPDKListenIp1_uint32, &local_addr.sin_addr);
    // local_addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(sockfd, (struct sockaddr*)&local_addr, sizeof(local_addr)) == -1){
        return -1;
    }

    char buf[BUFER_SIZE];
    while(1){
        int n = recvfrom(sockfd, buf, BUFER_SIZE, 0, 
                            (struct sockaddr*)&client_addr, &client_addr_len);
        if (n < 0){
            printf("recvfrom n: %d\n", n);
            continue;
        }else{
            printf("recv: %s\n", buf);
            sendto(sockfd, buf, n, 0, 
                        (struct sockaddr*)&client_addr, client_addr_len);
        }  
    }

    return 0;
}

int ps_tcp_entry(void* arg){
    (void)arg;

    int listenfd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenfd == -1){
        printf("socket error\n");
    }

    struct sockaddr_in local_addr, client_addr;
    socklen_t client_addr_len;
    memset(&local_addr, 0, sizeof(struct sockaddr_in));

    local_addr.sin_port = htons(8888);
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = htonl(INADDR_ANY);

    int ret = bind(listenfd, (struct sockaddr*)&local_addr, sizeof(struct sockaddr_in));
    if (ret < 0){
        printf("bind erorr\n");
    }

    ret = listen(listenfd, 12);
    if (ret < 0){
        printf("listen erorr\n");
    }
    
    while(1){
        int connfd = accept(listenfd, (struct sockaddr*)&client_addr, &client_addr_len);
        if (connfd < 0){
            printf("accept error\n");
            break;
        }

        char recv_buffer[1024] = {0};
        while(1){
            int nrecv = recv(connfd, recv_buffer, 1024, 0);
            printf("tcp entry recv: %s, %d\n", recv_buffer, nrecv);
            if (nrecv > 0){
                send(connfd, recv_buffer, nrecv, 0);
                // printf("send success\n");
            } else if (nrecv == 0){
                close(connfd);
                break;
            } else{
                
            }
        }
    }
    close(listenfd);
    return 0;
}

int ps_epoll_entry(void* arg){
    (void)arg;

    int listenfd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenfd == -1){
        printf("socket error\n");
    }

    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(struct sockaddr_in));

    local_addr.sin_port = htons(8888);
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = htonl(INADDR_ANY);

    int ret = bind(listenfd, (struct sockaddr*)&local_addr, sizeof(struct sockaddr_in));
    if (ret < 0){
        printf("bind erorr\n");
    }

    ret = listen(listenfd, 12);

    int epfd = epoll_create(1);

    struct epoll_event ev, events[1024];
    ev.events = EPOLLIN;
    ev.data.fd = listenfd;

    epoll_ctl(epfd, EPOLL_CTL_ADD, listenfd, &ev);

    while(1){
        int nready = epoll_wait(epfd, events, 1024, -1);
        if (nready < 0) continue;
        int i = 0;
        for (i = 0; i < nready; i++){
            if (listenfd == events[i].data.fd){
                struct sockaddr_in client_addr;
                socklen_t client_addr_len;
                int connfd = accept(listenfd, (struct sockaddr*)&client_addr, &client_addr_len);
                
                struct epoll_event ev;
                ev.data.fd = connfd;
                ev.events = EPOLLIN;
                epoll_ctl(epfd, EPOLL_CTL_ADD, connfd, &ev);
            }else{  // clientfd
                int connfd = events[i].data.fd;
                char recv_buffer[1024] = {0};
                int nrecv = recv(connfd, recv_buffer, 1024, 0);
                printf("[APP] recv fd=%d nrecv=%d data=%.*s\n",
                    connfd, nrecv, nrecv > 0 ? nrecv : 0, recv_buffer);
                if (nrecv > 0){
                    // printf("tcp entry recv: %s\n", recv_buffer);
                }
                // printf("tcp entry recv: %s\n", recv_buffer);
                if (nrecv > 0){
                    int nsent = send(connfd, recv_buffer, nrecv, 0);
                    printf("[APP] send fd=%d nsent=%d\n", connfd, nsent);
                } else if (nrecv == 0){
                    epoll_ctl(epfd, EPOLL_CTL_DEL, connfd, NULL);
                    close(connfd);
                    break;
                } else{
                    
                }
            }
        }
    }
}

extern int ps_tcp_client(void* arg);
int ps_tcp_client(void* arg){
    (void)arg;

    int sockfd,sendbytes;
    struct sockaddr_in serv_addr;

    if((sockfd = socket(AF_INET,SOCK_STREAM,0)) < 0) {
        perror("socket");
        exit(1);
    }


    serv_addr.sin_family 	= AF_INET;
    serv_addr.sin_port 		= htons(8888); 
    serv_addr.sin_addr.s_addr   = inet_addr("192.168.137.100"); 
    bzero(&(serv_addr.sin_zero),8); 


    if((connect(sockfd, (struct sockaddr *)&serv_addr,sizeof(struct sockaddr))) < 0) {
        perror("connect failed!");
        exit(1);
    }

    printf("connect successful! \n");
    char sendbuf[8192];
    memset(sendbuf, 'A', sizeof(sendbuf));
    if((sendbytes = send(sockfd, sendbuf, 8192, 0)) < 0) {
        perror("send");
        exit(1);
    }

    char buffer[1024] = {0};
    int nrecv = recv(sockfd, buffer, 1024, 0);
    printf("client recv[%d]: %s\n", nrecv, buffer);

    // printf("send successful! %d \n",sendbytes);

    close(sockfd);

    return 0;
}

int ps_app(void* arg){
    return ps_tcp_client(arg);
}
