//===- sioc/OrderGraph.h - Build the total activation timeline -*- C++ -*-===//
#ifndef SIOC_ORDERGRAPH_H
#define SIOC_ORDERGRAPH_H

#include "sioc/Model.h"

#include <map>
#include <string>
#include <vector>

namespace sioc {

/// One node in the total activation timeline.
struct Activation {
  std::string VarId;
  /// 0-based position in the whole program's activation order.  Lower runs
  /// first.  Destruction runs in descending order of this index.
  int Index = -1;
  /// Which TU contributed the activation and how confident we are.
  std::string TU;
};

/// The merged view of the program used by Diagnose/Fixit.
struct Graph {
  /// var Id -> activation.
  std::map<std::string, Activation> ByVar;
  /// Ordered activations.
  std::vector<Activation> Order;
  /// Fully-expanded sets of effects.
  /// var Id -> all accesses performed during its initialization.
  std::map<std::string, std::vector<Access>> CtorEffects;
  std::map<std::string, std::vector<Access>> DtorEffects;
  /// Var ids whose effects are known to be incomplete (opaque call reachable).
  std::set<std::string> CtorOpaque, DtorOpaque;
  /// Vars with no known activation index (e.g. never appeared in an init array,
  /// or defined in a TU the frontend did not see).  Reading these in a ctor is
  /// reported separately, not as UBI.
  std::set<std::string> Unordered;
  /// Local problems worth reporting.
  std::vector<std::string> Notes;
};

/// Build the timeline by aligning the frontend's per-TU activation order with
/// the linker's TU sequence, then expanding effects interprocedurally.
void buildGraph(const ProgramModel &P, const LinkOrder &L, Graph &G);

} // namespace sioc

#endif // SIOC_ORDERGRAPH_H
