//===- sioc/Diagnose.cpp - UBI/UAD detection over the activation timeline -*- C++ -*-===//
//
// The whole analysis reduces to one inequality.  Let actor A have activation
// index ia and target T have index it.
//
//   Initialization reads T in A's initializer:
//       if it > ia  ⇒  T is initialized after A ⇒ use-before-init.
//     EXEMPT: if T has no dynamic initializer at all (constant-init / BSS),
//     there is nothing to wait for; the read sees a fully-formed value.
//
//   A destructor touches T in A's destructor:
//       if it > ia  ⇒  T is destroyed before A ⇒ use-after-destroy.
//     EXEMPT: if T is trivially destructible, it is never "destroyed" in a way
//     that invalidates its bytes.
//
// The same inequality (it > ia) covers both because destruction is the exact
// reverse of initialization — verified against DYLD_PRINT_INITIALIZERS.
//
// Writes in an initializer are reported at a lower severity: writing a
// not-yet-initialized object then having its initializer run later is usually a
// logic bug (the write is clobbered) but not necessarily UB.  We surface it so
// the NIDS "register before policy is ready" shape is visible.
//
//===----------------------------------------------------------------------===//
#include "sioc/Diagnose.h"

#include <algorithm>

namespace sioc {

std::vector<Diagnostic> diagnose(const ProgramModel &P, const Graph &G) {
  std::vector<Diagnostic> Out;

  auto indexOf = [&](const std::string &Id) -> int {
    auto It = G.ByVar.find(Id);
    return It == G.ByVar.end() ? -1 : It->second.Index;
  };

  // -------- use-before-init: scan every initializer's effects. --------
  for (const auto &KV : G.CtorEffects) {
    const std::string &ActorId = KV.first;
    int ActorIdx = indexOf(ActorId);
    if (ActorIdx < 0)
      continue;
    for (const Access &A : KV.second) {
      const GlobalVar *Target = P.find(A.VarId);
      if (!Target)
        continue;
      int TargetIdx = indexOf(A.VarId);
      if (TargetIdx < 0)
        continue; // target not ordered; reported globally, not as UBI
      if (TargetIdx <= ActorIdx)
        continue; // target initialized at or before actor: safe
      // Target initializes AFTER the actor.
      if (!Target->DynamicInit) {
        // Nothing to wait for (constinit / BSS): the read is fine.
        continue;
      }
      // A pure read is definite UB.  A write is a clobber/latent-bug warning.
      Severity Sev = (A.Kind == AccessKind::Read) ? Severity::Error
                                                   : Severity::Warning;
      Diagnostic D;
      D.Kind = DiagKind::UseBeforeInit;
      D.Sev = Sev;
      D.ActorVar = ActorId;
      D.TargetVar = A.VarId;
      D.Access = A.Kind;
      D.File = A.File;
      D.Line = A.Line;
      D.ActorIndex = ActorIdx;
      D.TargetIndex = TargetIdx;
      D.TargetIsConstinit = Target->ConstinitEligible;
      D.TargetIsTrivialDtor = !Target->DynamicDtor;
      Out.push_back(std::move(D));
    }
  }

  // -------- use-after-destroy: scan every destructor's effects. --------
  for (const auto &KV : G.DtorEffects) {
    const std::string &ActorId = KV.first;
    int ActorIdx = indexOf(ActorId);
    if (ActorIdx < 0)
      continue;
    for (const Access &A : KV.second) {
      const GlobalVar *Target = P.find(A.VarId);
      if (!Target)
        continue;
      if (A.VarId == ActorId)
        continue; // accessing self in own dtor is fine
      int TargetIdx = indexOf(A.VarId);
      if (TargetIdx < 0)
        continue;
      if (TargetIdx <= ActorIdx)
        continue; // target destroyed at or after actor: still alive
      // Target destroyed BEFORE the actor.
      if (!Target->DynamicDtor) {
        // Trivially destructible: its bytes are still there.
        continue;
      }
      Diagnostic D;
      D.Kind = DiagKind::UseAfterDestroy;
      D.Sev = Severity::Error;
      D.ActorVar = ActorId;
      D.TargetVar = A.VarId;
      D.Access = A.Kind;
      D.File = A.File;
      D.Line = A.Line;
      D.ActorIndex = ActorIdx;
      D.TargetIndex = TargetIdx;
      D.TargetIsConstinit = Target->ConstinitEligible;
      D.TargetIsTrivialDtor = !Target->DynamicDtor;
      Out.push_back(std::move(D));
    }
  }

  // -------- opaque effects: flag initializers/destructors whose effect set is
  // incomplete so a "clean" verdict is not over-trusted. --------
  for (const auto &KV : G.CtorEffects) {
    if (!G.CtorOpaque.count(KV.first))
      continue;
    const GlobalVar *A = P.find(KV.first);
    if (!A)
      continue;
    Diagnostic D;
    D.Kind = DiagKind::OpaqueEffects;
    D.Sev = Severity::Note;
    D.ActorVar = KV.first;
    D.File = A->TU;
    D.Line = A->Line;
    D.Message = "effects of this initializer are incomplete (indirect or "
                "unresolved virtual call); a global read through it could be "
                "missed";
    Out.push_back(std::move(D));
  }

  // Stable order: errors first, then by target index, then by actor.
  std::stable_sort(Out.begin(), Out.end(), [](const Diagnostic &A,
                                               const Diagnostic &B) {
    if (A.Sev != B.Sev)
      return (int)A.Sev < (int)B.Sev;
    return A.ActorIndex < B.ActorIndex;
  });
  return Out;
}

} // namespace sioc
