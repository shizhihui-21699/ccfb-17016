//===- sioc/Fixit.cpp - Remediation suggestions -*- C++ -*-===//
//
// Remediations, in order of preference, with explicit hot-path cost.  The
// guidance is deliberately precise about what each fix can and cannot do:
//
//   constinit
//     Moves initialization to compile time; the variable has NO dynamic
//     initializer, so a read from any other initializer is safe.  Fixes
//     use-before-init only.  It does NOT fix use-after-destroy: a constinit
//     object with a non-trivial destructor is still destroyed in reverse order.
//     Requires (a) a constant-expression initializer and (b) constant
//     destruction — for a policy singleton whose constructor reads config, this
//     means restructuring the type into a plain aggregate that can be filled
//     from constant data.
//
//   construct-on-first-use (function-local static)
//     Fixes use-before-init (construction is deferred to first use).  Adds a
//     guard variable and an acquire load to EVERY call — rejected outright for
//     hot-path variables.
//
//   explicit staged initialization
//     Construct in a controlled order before the data plane starts; expose a
//     `constinit` pointer or aggregate that the hot path dereferences directly
//     (one load, no guard, no branch).  Recommended for hot-path singletons.
//     For use-after-destroy, pair it with an explicit teardown order.
//
// The engine never proposes turning a hot-path access into a guarded call.
//
//===----------------------------------------------------------------------===//
#include "sioc/Fixit.h"

#include <algorithm>

namespace sioc {
namespace {

std::string declOf(const GlobalVar &GV) {
  return GV.DisplayName.empty() ? GV.Id : GV.DisplayName;
}

bool isHot(const GlobalVar &GV, const FixitOptions &Opts) {
  if (GV.HotPath)
    return true;
  for (const std::string &H : Opts.HotPathVars)
    if (H == GV.Id || H == GV.DisplayName)
      return true;
  return false;
}

/// A type supports constinit's constant-destruction requirement only if it has
/// a trivial destructor (then there is nothing to register/destroy).
bool TrivialDtor(const GlobalVar &GV) { return !GV.DynamicDtor; }

} // namespace

std::vector<Fixit> suggestFixes(const Diagnostic &D, const ProgramModel &P,
                                const Graph &G, const FixitOptions &Opts) {
  (void)G;
  std::vector<Fixit> Out;
  const GlobalVar *Target = P.find(D.TargetVar);
  const GlobalVar *Actor = P.find(D.ActorVar);
  if (!Target)
    return Out;

  const std::string T = declOf(*Target);
  const std::string ActorName = Actor ? declOf(*Actor) : D.ActorVar;
  const bool Hot = isHot(*Target, Opts);
  const bool UBI = D.Kind == DiagKind::UseBeforeInit;

  std::string Head;
  if (UBI) {
    Head = "`" + T + "` is initialized at step " +
           std::to_string(D.TargetIndex) + ", after `" + ActorName + "` (step " +
           std::to_string(D.ActorIndex) + ") accesses it here.";
  } else {
    Head = "`" + T + "` is destroyed before `" + ActorName +
           "`'s destructor runs (destruction is the reverse of init order).";
  }

  // ---- constinit: only meaningful for use-before-init ----
  if (UBI) {
    Fixit F;
    F.VarId = D.TargetVar;
    if (TrivialDtor(*Target) && !Target->DynamicInit) {
      // Already constant-initialized would not be a hazard; this branch is a
      // safety net, but reachable only in odd cases.
      F.Title = "Make `" + T + "` constinit";
      F.HotPathSafe = true;
      F.Body = Head +
               "\n  constinit moves the initializer to compile time; no dynamic "
               "initializer remains, so the read is always safe.";
    } else {
      F.Title = "Make `" + T + "` constinit (requires a constant initializer)";
      F.HotPathSafe = true;
      std::string Why;
      if (!TrivialDtor(*Target))
        Why = "  Note: its type has a non-trivial destructor, so constinit "
              "requires making destruction constant too (typically by turning "
              "the type into a plain aggregate / dropping the destructor). "
              "That also removes the destruction-order hazard.";
      F.Body = Head +
               "\n  If the initializer can be expressed as a constant "
               "expression, declare it `constinit`:\n"
               "    constinit " + Target->TypeName + " " + T +
               " = /* constant */;\n" + Why +
               "\n  Cost: none — evaluated at compile time, no guard, hot-path "
               "safe.  Defined at " + Target->TU + ":" +
               std::to_string(Target->Line) + ".";
    }
    Out.push_back(std::move(F));
  } else {
    Fixit F;
    F.VarId = D.TargetVar;
    F.Title = "constinit does not fix use-after-destroy";
    F.HotPathSafe = false;
    F.Body = Head +
             "\n  A constinit object with a non-trivial destructor is still "
             "destroyed in reverse order, so constinit does not help here. Use "
             "an explicit teardown order (below), or make the object live for "
             "the whole program (leak-on-exit / immortal object).";
    Out.push_back(std::move(F));
  }

  // ---- construct-on-first-use ----
  {
    Fixit F;
    F.VarId = D.TargetVar;
    F.Title = "Construct-on-first-use function-local static";
    std::string Body =
        Head +
        "\n  Pattern:\n    " + Target->TypeName + " &" + T + "() {\n"
        "        static " + Target->TypeName + " instance;  // constructed on "
        "first call\n"
        "        return instance;\n    }\n";
    if (!UBI) {
      Body +=
          "  This defers construction but does NOT control destruction order — "
          "the static is still destroyed at exit, still in reverse of its first-"
          "use construction. It does not fix use-after-destroy.";
      F.HotPathSafe = false;
    } else if (Hot) {
      Body +=
          "  REJECTED for `" + T + "`: it is on the data-plane hot path. A "
          "function-local static adds a guard variable and an acquire load on "
          "every call — exactly the per-access check that must not appear on "
          "the hot path. Use explicit staged initialization instead.";
      F.HotPathSafe = false;
    } else {
      Body +=
          "  Cost: one guard-variable check (acquire load + branch) per call "
          "after the first. Acceptable at cold call sites (registration, config "
          "load); not on the hot path.";
      F.HotPathSafe = false;
    }
    F.Body = std::move(Body);
    Out.push_back(std::move(F));
  }

  // ---- explicit staged initialization ----
  {
    Fixit F;
    F.VarId = D.TargetVar;
    F.Title = "Explicit staged initialization";
    std::string Body =
        Head +
        "\n  Make the order explicit instead of relying on link order:\n"
        "    // a constinit handle; the hot path reads this directly\n"
        "    inline constinit const " + Target->TypeName + " *g_" + T +
        "_p = nullptr;\n"
        "    void initialize_detection() {   // call once, before data plane\n"
        "        g_" + T + "_p = &make_" + T + "();\n"
        "    }\n"
        "  Hot-path code dereferences `g_" + T +
        "_p` — one load, no guard, no branch.";
    if (!UBI) {
      Body +=
          "\n  For shutdown, add an explicit teardown: a `shutdown_detection()` "
          "that flushes alerts before the logger is destroyed, instead of "
          "relying on reverse-order destruction.";
    }
    F.Body = std::move(Body);
    F.HotPathSafe = true;
    Out.push_back(std::move(F));
  }

  // Hot-path-safe fixes first.
  std::stable_sort(Out.begin(), Out.end(), [](const Fixit &A, const Fixit &B) {
    return A.HotPathSafe && !B.HotPathSafe;
  });
  return Out;
}

} // namespace sioc
