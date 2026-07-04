#include "ps_sock.h"

t_ps_inet_sock* g_fd_table[PS_MAX_FDS] = {0};
pthread_mutex_t g_fd_table_lock = PTHREAD_MUTEX_INITIALIZER;

int ps_install_fd(t_ps_inet_sock* sock){
    pthread_mutex_lock(&g_fd_table_lock);
    int fd = sock->fd;
    if (g_fd_table[fd] != NULL){
        printf("ps_install_fd: fd error\n");
        pthread_mutex_unlock(&g_fd_table_lock);
        return -1;
    }

    g_fd_table[fd] = sock;
    pthread_mutex_unlock(&g_fd_table_lock);

    return 0;
}

int ps_uninstall_fd(t_ps_inet_sock* sock){
    int fd = sock->fd;
    pthread_mutex_lock(&g_fd_table_lock);
    if (g_fd_table[fd] == NULL){
        printf("ps_uninstall_fd: fd error\n");
        pthread_mutex_unlock(&g_fd_table_lock);
        return -1;
    }

    g_fd_table[fd] = NULL;
    rte_free(sock->send_buffer);
    rte_free(sock->recv_buffer);
    rte_free(sock);

    pthread_mutex_unlock(&g_fd_table_lock);
    return 0;
}

// lookup free fd in bitmap
int ps_get_free_fd(void){
    int fd;

    pthread_once(&g_fd_once, ps_fd_bitmap_init_once);
    pthread_mutex_lock(&g_fd_lock);

    fd = ps_find_next_zero_fd(g_next_fd, PS_MAX_FDS);

    if (fd < 0 && g_next_fd > 3)
        fd = ps_find_next_zero_fd(3, g_next_fd);

    if (fd < 0) {
        pthread_mutex_unlock(&g_fd_lock);
        return -EMFILE;
    }

    ps_fd_set((unsigned int)fd);

    g_next_fd = (unsigned int)fd + 1;
    if (g_next_fd >= PS_MAX_FDS)
        g_next_fd = 3;

    pthread_mutex_unlock(&g_fd_lock);

    return fd;
}

