#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum { COLOR_RED, COLOR_GREEN, COLOR_BLUE } Color;

struct node {
    int value;
    Color color;
    char name[16];
    struct node *next;
};

int total_count;
struct node head;

__attribute__((noinline)) int sum_list(struct node *n) {
    int total = 0;
    while (n) {
        if (n->color == COLOR_GREEN)
            total += n->value;
        n = n->next;
    }
    return total;
}

__attribute__((noinline)) void fill(int *arr, int n) {
    for (int i = 0; i < n; i++)
        arr[i] = i * 3;
}

__attribute__((noinline)) struct node *make_node(int v, const char *name) {
    struct node *n = (struct node *)malloc(sizeof *n);
    n->value = v;
    n->color = COLOR_GREEN;
    strcpy(n->name, name);
    n->next = head.next;
    head.next = n;
    total_count++;
    return n;
}

int main(int argc, char **argv) {
    int a[8];
    make_node(argc, argv[0]);
    fill(a, 8);
    printf("%d %d %d\n", sum_list(head.next), a[3], total_count);
    return 0;
}
