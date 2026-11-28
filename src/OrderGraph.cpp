//===- sioc/OrderGraph.cpp - Build the total activation timeline -*- C++ -*-===//
//
// Combines the two halves of the order:
//
//   frontend:  within TU B, activated vars in declaration order  [b1, b2, b3]
//   linker:    TUs in init-array order                          [A, B, C]
//   ⇒ total activation order:  A's vars, then B's [b1,b2,b3], then C's.
//
// Each variable's activation index is its position in that concatenation.
// Destruction reverses it.  This is exactly the ABI behaviour verified against
// DYLD_PRINT_INITIALIZERS.
//
// Effects are then expanded: a ctor's direct accesses + the transitive closure
// of accesses of every function it calls (through function summaries collected
// from all TUs).  Cycles are bounded by a visited set.
//
//===----------------------------------------------------------------------===//
#include "sioc/OrderGraph.h"

#include <algorithm>
#include <functional>
#include <set>

namespace sioc {
namespace {

/// Match a linker TU name (e.g. "rule.o") to a frontend TU base ("rule.cpp" or
/// "rule").  Both are derived from the same source: the object file is normally
/// `<src-basename>.o`, and __GLOBAL__sub_I_<src-basename>.  Accept:
///   exact match, or  linker "X.o"  <->  frontend "X.cpp" / "X.cc" / "X.cxx".
bool tuMatches(const std::string &LinkerTU, const std::string &FrontBase) {
  if (LinkerTU == FrontBase)
    return true;
  auto stemOf = [](std::string S) {
    size_t Dot = S.find_last_of('.');
    return Dot == std::string::npos ? S : S.substr(0, Dot);
  };
  std::string A = stemOf(LinkerTU);
  std::string B = stemOf(FrontBase);
  return !A.empty() && A == B;
}

/// Recursively collect all accesses reachable from a function, following call
/// summaries.  Virtual calls are expanded to every overrider in the program
/// (sound: if any overrider touches the global, the call may too).  Records
/// whether anything genuinely opaque (a function-pointer call) was reachable.
void expandFunction(const ProgramModel &P, const std::string &FnId,
                    std::vector<Access> &Out, bool &Opaque,
                    std::set<std::string> &VisitedAll,
                    std::set<std::string> &OnStack) {
  if (OnStack.count(FnId))
    return; // recursion
  OnStack.insert(FnId);
  auto It = P.Functions.find(FnId);
  if (It != P.Functions.end()) {
    const FunctionEffects &FE = It->second;
    if (FE.HasOpaqueCall)
      Opaque = true;
    for (const Access &A : FE.Direct) {
      Access Copy = A;
      Copy.InFunction = FnId;
      Out.push_back(std::move(Copy));
    }
    for (const std::string &Callee : FE.Callees)
      expandFunction(P, Callee, Out, Opaque, VisitedAll, OnStack);
    for (const std::string &VCall : FE.VirtualCallees) {
      auto Ovr = P.Overriders.find(VCall);
      if (Ovr == P.Overriders.end()) {
        // No overrider found: either a library virtual (harmless) or an
        // unimplemented pure virtual.  Not a blind spot for our globals.
        continue;
      }
      // Conservative: follow every overrider that could be dynamically invoked.
      for (const std::string &Impl : Ovr->second)
        expandFunction(P, Impl, Out, Opaque, VisitedAll, OnStack);
    }
  } else {
    // A callee with no summary: either a library/system function (whose body we
    // did not and need not analyse — it cannot reference our file-scope
    // globals unless handed one, which the effect collector would have recorded
    // as a read), or a same-program function whose body we failed to see.  Only
    // the latter is a real blind spot.  The frontend marks genuine blind spots
    // via HasOpaqueCall, so reaching here with an unknown id is a library call
    // and is NOT treated as opaque.
  }
  OnStack.erase(FnId);
  VisitedAll.insert(FnId);
}

void expandVarEffects(const ProgramModel &P, const GlobalVar &GV, bool Ctor,
                      std::vector<Access> &Out, bool &Opaque) {
  const std::vector<Access> &Direct = Ctor ? GV.CtorDirect : GV.DtorDirect;
  const std::vector<std::string> &Calls = Ctor ? GV.CtorCalls : GV.DtorCalls;
  const std::vector<std::string> &VCalls =
      Ctor ? GV.CtorVirtualCalls : GV.DtorVirtualCalls;
  bool BaseOpaque = Ctor ? GV.CtorOpaque : GV.DtorOpaque;
  Opaque = BaseOpaque;
  for (const Access &A : Direct)
    Out.push_back(A);
  std::set<std::string> Visited, OnStack;
  for (const std::string &Callee : Calls)
    expandFunction(P, Callee, Out, Opaque, Visited, OnStack);
  for (const std::string &VCall : VCalls) {
    auto Ovr = P.Overriders.find(VCall);
    if (Ovr == P.Overriders.end())
      continue;
    for (const std::string &Impl : Ovr->second)
      expandFunction(P, Impl, Out, Opaque, Visited, OnStack);
  }
}

} // namespace

void buildGraph(const ProgramModel &P, const LinkOrder &L, Graph &G) {
  G = Graph{};

  // Map from frontend TU base -> TUModel.
  // Try to place each TU's activations at its position in the linker order.
  std::set<std::string> PlacedTUs;
  int Next = 0;

  auto placeTU = [&](const TUModel &TU) {
    for (const std::string &Id : TU.ActivationOrder) {
      if (G.ByVar.count(Id))
        continue; // already placed (e.g. inline var seen in two TUs)
      Activation A;
      A.VarId = Id;
      A.Index = Next++;
      A.TU = TU.Base;
      G.ByVar[Id] = A;
      G.Order.push_back(A);
    }
  };

  for (const std::string &LinkerTU : L.FlatInitOrder) {
    for (const TUModel &TU : P.TUs) {
      if (PlacedTUs.count(TU.Base))
        continue;
      if (tuMatches(LinkerTU, TU.Base)) {
        placeTU(TU);
        PlacedTUs.insert(TU.Base);
        break;
      }
    }
  }

  // Any TU the linker order did not mention (e.g. its init array was empty or
  // it was not in the image) is appended, and flagged.  Vars from such TUs are
  // still ordered among themselves but their absolute position is uncertain.
  std::vector<std::string> Unplaced;
  for (const TUModel &TU : P.TUs) {
    if (PlacedTUs.count(TU.Base))
      continue;
    if (TU.ActivationOrder.empty())
      continue;
    Unplaced.push_back(TU.Base);
    placeTU(TU);
  }
  if (!Unplaced.empty()) {
    std::string Msg = "TU(s) not found in link order, appended at end: ";
    for (size_t I = 0; I < Unplaced.size(); ++I) {
      if (I)
        Msg += ", ";
      Msg += Unplaced[I];
    }
    G.Notes.push_back(Msg);
  }

  if (!L.Exact)
    G.Notes.push_back("initialization order is not exact; results are "
                      "indicative of the given order, not the shipped binary");

  // Expand effects for every activated var.
  for (const auto &KV : P.Vars) {
    const std::string &Id = KV.first;
    const GlobalVar &GV = KV.second;
    if (!GV.IsActivated())
      continue;
    std::vector<Access> CE, DE;
    bool Co = false, Do = false;
    if (GV.DynamicInit) {
      expandVarEffects(P, GV, /*Ctor=*/true, CE, Co);
      G.CtorEffects[Id] = std::move(CE);
      if (Co)
        G.CtorOpaque.insert(Id);
    }
    if (GV.DynamicDtor) {
      expandVarEffects(P, GV, /*Ctor=*/false, DE, Do);
      G.DtorEffects[Id] = std::move(DE);
      if (Do)
        G.DtorOpaque.insert(Id);
    }
  }
}

} // namespace sioc
