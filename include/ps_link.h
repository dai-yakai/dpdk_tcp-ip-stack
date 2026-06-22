#ifndef __PS_LINK_H__
#define __PS_LINK_H__

// Doubly Linked List

// head insert
#define LL_ADD(list, item) do {                  \
    if ((item) == NULL) break;                   \
    (item)->prev = NULL;                         \
    (item)->next = (list)->head;                 \
    if ((list)->head != NULL) {                  \
        (list)->head->prev = (item);             \
    }                                            \
    (list)->head = (item);                       \
} while (0)

#define LL_DELETE(list, item) do {                              \
    if (item == NULL)   break;                                  \
    if (item->prev != NULL) item->prev->next = item->next;      \
    if (item->next != NULL) item->next->prev = item->prev;      \
    if (item == list->head) list->head = item->next;            \
    item->prev = item->next = NULL;                             \
} while(0);                                                     \

#endif