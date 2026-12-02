#include "clamav.h"

/* Linking this consumer checks the static target's transitive dependencies.
 * It is not an independent bytecode-module or large-file qualification. */
int main(void)
{
    struct cl_engine *engine;
    if (cl_init(CL_INIT_DEFAULT) != CL_SUCCESS)
        return 1;
    engine = cl_engine_new();
    if (engine == NULL)
        return 2;
    return cl_engine_free(engine) == CL_SUCCESS ? 0 : 3;
}
