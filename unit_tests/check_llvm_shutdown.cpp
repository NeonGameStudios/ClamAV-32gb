#include "clamav.h"
#include "llvm/Support/raw_ostream.h"

/* Late stream use plus repeated initialization exposed the shutdown vptr
 * violation even when scan output and all native assertions were correct. */
int main(int argc, char **)
{
    if (argc > 1)
        llvm::errs() << "stderr-before-cl-init\n";
    for (int i = 0; i < 2; ++i) {
        if (cl_init(CL_INIT_DEFAULT) != CL_SUCCESS)
            return 1;
    }
    llvm::errs() << "stderr-after-cl-init\n";
    return 0;
}
