// Data-plane hot path reads g_policy on every packet; a guarded access there is
// unacceptable.  The rule ctor also reads g_policy, and is linked before it.
struct Policy { int mode; Policy(); };
Policy::Policy() : mode(1) {}
extern Policy g_policy;   // hmm, defined below
struct Rule { Rule(); ~Rule(); };
Rule::Rule() { (void)g_policy.mode; }
Rule::~Rule() {}
Rule g_rule;
Policy g_policy;

[[clang::annotate("sioc::hot")]]
int fast_path() { return g_policy.mode; }

int main() { return fast_path(); }
