#include <arpa/inet.h>
#include <string.h>

#define BUFER_SIZE 4096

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