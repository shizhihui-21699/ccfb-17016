//===- sioc/Diagnose.h - UBI/UAD detection over the activation timeline -*- C++ -*-===//
#ifndef SIOC_DIAGNOSE_H
#define SIOC_DIAGNOSE_H

#include "sioc/Model.h"
#include "sioc/OrderGraph.h"

#include <string>
#include <vector>

namespace sioc {

enum class Severity { Error, Warning, Note };

enum class DiagKind {
  UseBeforeInit,     // read of a not-yet-initialized global in an initializer
  UseAfterDestroy,   // access of an already-destroyed global in a destructor
  InitOrderCrash,    // harder: a ctor that writes a var initialized later, with
                    // an ordering that reorders ctor relative to that write
  OpaqueEffects,     // effects could not be fully resolved
};

struct Diagnostic {
  DiagKind Kind;
  Severity Sev = Severity::Error;
  /// The variable whose initializer/destructor is doing the accessing.
  std::string ActorVar;
  /// The variable being accessed.
  std::string TargetVar;
  AccessKind Access = AccessKind::Read;
  /// Source loc of the access.
  std::string File;
  unsigned Line = 0;
  std::string Message;
  /// Why this is safe/unsafe; filled from the model for the fixit engine.
  bool TargetIsConstinit = false;
  bool TargetIsTrivialDtor = false;
  /// If both are activated, their indices (for the report).
  int ActorIndex = -1;
  int TargetIndex = -1;
};

/// Run the detection over a fully built graph.
std::vector<Diagnostic> diagnose(const ProgramModel &P, const Graph &G);

} // namespace sioc

#endif // SIOC_DIAGNOSE_H
