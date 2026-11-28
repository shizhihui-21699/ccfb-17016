//===- sioc/Fixit.h - Remediation suggestions -*- C++ -*-===//
#ifndef SIOC_FIXIT_H
#define SIOC_FIXIT_H

#include "sioc/Diagnose.h"
#include "sioc/Model.h"
#include "sioc/OrderGraph.h"

#include <string>
#include <vector>

namespace sioc {

struct FixitOptions {
  /// Variable names/ids on the data-plane hot path. Reading these must stay a
  /// plain load — no guard, no branch.  A fix that would introduce a guard on
  /// such a variable is rejected.
  std::vector<std::string> HotPathVars;
  /// Force every suggested fix through the hot-path filter even for vars not
  /// listed, when the var is read inside a function annotated
  /// [[clang::annotate("sioc::hot")]].
  bool RespectHotAnnotations = true;
};

struct Fixit {
  std::string VarId;
  std::string Title;
  std::string Body;
  /// True if the fix is known safe on the hot path (constinit / plain pointer).
  bool HotPathSafe = false;
};

/// Generate fixes for a diagnostic, plus optional program-level advice.
std::vector<Fixit> suggestFixes(const Diagnostic &D, const ProgramModel &P,
                                const Graph &G, const FixitOptions &Opts);

} // namespace sioc

#endif // SIOC_FIXIT_H
