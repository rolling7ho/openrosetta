#include <stdio.h>
#include <stdlib.h>

int main(void) {
    const char *env = getenv("OPENROSETTA_CHAIN_TEST");
    printf("ARM64_GRANDCHILD|env=%s\n", env ? env : "missing");
    fflush(stdout);
    return 42;
}
