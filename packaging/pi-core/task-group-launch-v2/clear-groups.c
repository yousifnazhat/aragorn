/* Trusted pre-exec stage for ONE compiled-in task role. No libc, files, input or lookup. */
#if defined(WORKER_ROLE) && !defined(SERVICE_ROLE)
#define SELF "/opt/aragorn/pi-runtime/observer/worker-credentials"
static const char *const target[] = {"/opt/aragorn/pi-runtime/observer/source-gate",
    "/opt/aragorn/pi-runtime/node/bin/node", "--disallow-code-generation-from-strings",
    "/opt/aragorn/pi-runtime/pi-core/entrypoint.js", 0};
#elif defined(SERVICE_ROLE) && !defined(WORKER_ROLE)
#define SELF "/opt/aragorn/bin/service-credentials"
static const char *const target[] = {"/opt/aragorn-cpython/bin/python3.12", "-I", "-S", "-B",
    "/opt/aragorn/bin/pi-fixed-task.py", 0};
#else
#error Exactly one fixed task role is required
#endif

enum { CAPGET=90, CAPSET=91, EXIT=93, GETRESUID=148, GETRESGID=150, SETFSUID=151,
       SETFSGID=152, GETGROUPS=158, SETGROUPS=159, PRCTL=167, EXECVE=221, CLOSE_RANGE=436 };
enum { BSET_READ=23, BSET_DROP=24, GET_NNP=39, AMBIENT=47, IS_SET=1, CLEAR_ALL=4,
       SETGID=6, SETPCAP=8, CAPS=(1u<<SETGID)|(1u<<SETPCAP) };
struct cap_header { unsigned version; int pid; };
struct cap_data { unsigned effective, permitted, inheritable; };
_Static_assert(sizeof(unsigned) == 4 && sizeof(long) == 8, "AArch64 LP64 only");

static long call(long nr, long a, long b, long c, long d, long e) {
    register long x0 __asm__("x0")=a, x1 __asm__("x1")=b, x2 __asm__("x2")=c,
                  x3 __asm__("x3")=d, x4 __asm__("x4")=e, x8 __asm__("x8")=nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x8) : "memory","cc");
    return x0;
}

static void require(int ok) {
    if (!ok) {
        call(EXIT,126,0,0,0,0);
        __builtin_trap();
    }
}

static int equal(const char *a, const char *b) {
    if (!a) return 0;
    while (*b && *a==*b) { ++a; ++b; }
    return *a==*b;
}

static unsigned fixed_ids(long getres, long getfs) {
    unsigned r=0,e=0,s=0;
    require(call(getres,(long)&r,(long)&e,(long)&s,0,0)==0 && r>0 && r<0x80000000u &&
            r==e && r==s && call(getfs,-1,0,0,0,0)==(long)r);
    return r;
}

static void caps(unsigned expected) {
    struct cap_header h={0x20080522u,0}; /* Linux capability ABI v3, our own thread */
    struct cap_data data[2];
    require(call(CAPGET,(long)&h,(long)data,0,0,0)==0);
    require(data[0].effective==expected && data[0].permitted==expected && data[0].inheritable==expected &&
            !data[1].effective && !data[1].permitted && !data[1].inheritable);
    for (unsigned i=0;i<=64;++i) {
        long bound=call(PRCTL,BSET_READ,i,0,0,0);
        if (bound==-22 && i>SETPCAP) return;
        require(i<64 && bound==(long)((i==SETGID || i==SETPCAP) && expected!=0));
        require(call(PRCTL,AMBIENT,IS_SET,i,0,0)==bound);
    }
    require(0);
}

__attribute__((used,noreturn)) void launch(const unsigned long *stack) {
    const char *const *argv=(const char *const *)(stack+1);
    const char *const env[]={0};
    unsigned group=0;
    require(stack[0]==1 && equal(argv[0],SELF) && !argv[1]);
    require(call(PRCTL,GET_NNP,0,0,0,0)==1 && call(CLOSE_RANGE,3,0xffffffffUL,2,0,0)==0);
    unsigned uid=fixed_ids(GETRESUID,SETFSUID), gid=fixed_ids(GETRESGID,SETFSGID);
    long n=call(GETGROUPS,1,(long)&group,0,0,0);
    require(n==0 || (n==1 && group==gid));
    caps(CAPS);
    require(call(SETGROUPS,0,0,0,0,0)==0);
    require(call(PRCTL,AMBIENT,CLEAR_ALL,0,0,0)==0 &&
            call(PRCTL,BSET_DROP,SETGID,0,0,0)==0 && call(PRCTL,BSET_DROP,SETPCAP,0,0,0)==0);
    struct cap_header h={0x20080522u,0};
    const struct cap_data zero[2]={{0,0,0},{0,0,0}};
    require(call(CAPSET,(long)&h,(long)zero,0,0,0)==0);
    caps(0);
    require(call(GETGROUPS,0,0,0,0,0)==0 && call(PRCTL,GET_NNP,0,0,0,0)==1 &&
            fixed_ids(GETRESUID,SETFSUID)==uid && fixed_ids(GETRESGID,SETFSGID)==gid);
    call(EXECVE,(long)target[0],(long)target,(long)env,0,0);
    require(0);
    __builtin_unreachable();
}

__asm__(".global _start\n.type _start,%function\n_start:\nmov x0,sp\nbl launch\nbrk #0\n");
