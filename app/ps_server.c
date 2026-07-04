#include <arpa/inet.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include "ps_hook.h"
#include "ps_api.h"

#define BUFER_SIZE 4096

int ps_tcp_entry(void* arg);


#if 0
int ps_udp_entry(void* arg){
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd == -1){
        return -1;
    }

    struct sockaddr_in local_addr, client_addr;
    socklen_t client_addr_len;
    memset(&local_addr, 0, sizeof(struct sockaddr_in));

    local_addr.sin_port = htons(8888);
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(sockfd, (struct sockaddr*)&local_addr, sizeof(local_addr)) == -1){
        return -1;
    }

    char buf[BUFER_SIZE];
    while(1){
        int n = recvfrom(sockfd, buf, BUFER_SIZE, 0, 
                            (struct sockaddr_in*)&client_addr, &client_addr_len);
        if (n < 0){
            continue;
        }else{
            printf("recv: %s\n", buf);
            sendto(sockfd, buf, strlen(buf), 0, 
                        (struct sockaddr*)&client_addr, client_addr_len);
        }
    }
}
#endif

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
            printf("tcp entry recv: %s\n", recv_buffer);
            if (nrecv > 0){
                send(connfd, recv_buffer, nrecv, 0);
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