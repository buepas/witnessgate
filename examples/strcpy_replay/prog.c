#include <stdio.h>
#include <string.h>
void vuln(const char *s) {
    char buf[16];
    strcpy(buf, s);
    printf("%s\n", buf);
}
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    vuln(argv[1]);
    return 0;
}
